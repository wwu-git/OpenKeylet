use crate::{
    crypto::harden_private_file,
    mcp_error::{DispatchState, McpErrorStage, McpToolError},
    model::SecretEnvelope,
    vault::Vault,
};
use anyhow::{Context, Result};
use atomic_write_file::AtomicWriteFile;
use chrono::{DateTime, Duration, Utc};
use fs2::FileExt;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    fs::{self, OpenOptions},
    io::Write,
    path::PathBuf,
    sync::{Arc, Mutex},
};
use uuid::Uuid;

const MAX_MEMORY_RECORDS: usize = 200;
const MAX_PERSISTED_RECORDS: usize = 500;
const RETENTION_DAYS: i64 = 7;
const MAX_CLIENT_REQUEST_ID_LEN: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionState {
    NotStarted,
    DispatchedUnknown,
    Completed,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ExecutionRecord {
    pub client_request_id: String,
    pub tool: String,
    pub project_id: Uuid,
    pub project_name: String,
    pub target_summary: String,
    pub action_summary: String,
    pub state: ExecutionState,
    pub started_at: String,
    pub updated_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signal: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_stage: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedLedgerDocument {
    version: u8,
    records: Vec<ExecutionRecord>,
}

#[derive(Clone)]
pub struct ExecutionLedger {
    vault: Vault,
    memory: Arc<Mutex<VecDeque<ExecutionRecord>>>,
}

pub struct ExecutionTicket {
    pub client_request_id: String,
    pub persisted: bool,
}

impl ExecutionLedger {
    pub fn new(vault: Vault) -> Self {
        Self {
            vault,
            memory: Arc::new(Mutex::new(VecDeque::new())),
        }
    }

    fn sidecar_path(&self) -> PathBuf {
        self.vault.data_dir().join("execution_ledger.enc.json")
    }

    fn lock_path(&self) -> PathBuf {
        self.vault.data_dir().join("execution_ledger.lock")
    }

    pub fn validate_client_request_id(raw: &str) -> Result<String, McpToolError> {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_CLIENT_REQUEST_ID_LEN
            || trimmed.chars().any(char::is_control)
        {
            return Err(McpToolError::new(
                McpErrorStage::InputValidation,
                DispatchState::No,
                "invalidClientRequestId",
                "clientRequestId must be a non-empty string up to 128 characters without control characters",
                "Provide a valid clientRequestId (e.g. a deployment ID or UUID) or omit it.",
            )
            .with_field("clientRequestId"));
        }
        Ok(trimmed.to_owned())
    }

    pub fn begin_not_started(
        &self,
        caller_request_id: Option<&str>,
        tool: &str,
        project_id: Uuid,
        project_name: String,
        target_summary: String,
        action_summary: String,
    ) -> Result<ExecutionTicket, McpToolError> {
        let (client_request_id, persisted) = match caller_request_id {
            Some(raw) => (Self::validate_client_request_id(raw)?, true),
            None => (Uuid::new_v4().to_string(), false),
        };

        let now = Utc::now().to_rfc3339();
        let record = ExecutionRecord {
            client_request_id: client_request_id.clone(),
            tool: tool.to_owned(),
            project_id,
            project_name,
            target_summary,
            action_summary,
            state: ExecutionState::NotStarted,
            started_at: now.clone(),
            updated_at: now,
            duration_ms: None,
            exit_code: None,
            signal: None,
            http_status: None,
            error_stage: None,
            error_code: None,
        };

        if persisted {
            if self.exists_in_memory(&client_request_id) {
                return Err(duplicate_request_error(&client_request_id));
            }
            self.with_persisted_doc_mut(|records| {
                if records
                    .iter()
                    .any(|entry| entry.client_request_id == client_request_id)
                {
                    return Err(duplicate_request_error(&client_request_id));
                }
                records.push(record.clone());
                Ok(())
            })?;
        }

        self.upsert_memory(record);
        Ok(ExecutionTicket {
            client_request_id,
            persisted,
        })
    }

    pub fn mark_dispatched(&self, ticket: &ExecutionTicket) {
        let now = Utc::now().to_rfc3339();
        self.update_record(ticket, |record| {
            record.state = ExecutionState::DispatchedUnknown;
            record.updated_at = now.clone();
        });
    }

    pub fn mark_completed_ssh(
        &self,
        ticket: &ExecutionTicket,
        duration_ms: u64,
        exit_code: Option<u32>,
        signal: Option<String>,
    ) {
        let now = Utc::now().to_rfc3339();
        let outcome_known = exit_code.is_some() || signal.is_some();
        self.update_record(ticket, |record| {
            record.state = if outcome_known {
                ExecutionState::Completed
            } else {
                ExecutionState::DispatchedUnknown
            };
            record.updated_at = now.clone();
            record.duration_ms = Some(duration_ms);
            record.exit_code = exit_code;
            record.signal = signal.clone();
            if !outcome_known {
                record.error_stage = Some(McpErrorStage::SshExec.as_str().to_owned());
                record.error_code = Some("sshRemoteOutcomeUnknown".to_owned());
            }
        });
    }

    pub fn mark_completed_http(
        &self,
        ticket: &ExecutionTicket,
        duration_ms: u64,
        status: u16,
    ) {
        let now = Utc::now().to_rfc3339();
        self.update_record(ticket, |record| {
            record.state = ExecutionState::Completed;
            record.updated_at = now.clone();
            record.duration_ms = Some(duration_ms);
            record.http_status = Some(status);
        });
    }

    pub fn mark_failed(
        &self,
        ticket: &ExecutionTicket,
        duration_ms: u64,
        error: &McpToolError,
    ) {
        let now = Utc::now().to_rfc3339();
        let next_state = match error.dispatched {
            DispatchState::No => ExecutionState::NotStarted,
            DispatchState::Unknown => ExecutionState::DispatchedUnknown,
            DispatchState::Yes => ExecutionState::Completed,
        };
        self.update_record(ticket, |record| {
            record.state = next_state;
            record.updated_at = now.clone();
            record.duration_ms = Some(duration_ms);
            record.error_stage = Some(error.stage.as_str().to_owned());
            record.error_code = Some(error.code.clone());
        });
    }

    pub fn query(
        &self,
        client_request_id: Option<&str>,
        project_id: Option<Uuid>,
        limit: usize,
        enabled_projects: &HashSet<Uuid>,
    ) -> Result<Vec<ExecutionRecord>, McpToolError> {
        let mut combined: HashMap<String, ExecutionRecord> = HashMap::new();
        if let Ok(persisted) = self.read_persisted_records() {
            for record in persisted {
                combined.insert(record.client_request_id.clone(), record);
            }
        }
        if let Ok(memory) = self.memory.lock() {
            for record in memory.iter() {
                let replace = combined
                    .get(&record.client_request_id)
                    .is_none_or(|existing| record.updated_at >= existing.updated_at);
                if replace {
                    combined.insert(record.client_request_id.clone(), record.clone());
                }
            }
        }

        let mut records: Vec<ExecutionRecord> = combined
            .into_values()
            .filter(|record| enabled_projects.contains(&record.project_id))
            .filter(|record| {
                if let Some(id) = client_request_id {
                    record.client_request_id == id
                } else {
                    true
                }
            })
            .filter(|record| {
                if let Some(pid) = project_id {
                    record.project_id == pid
                } else {
                    true
                }
            })
            .collect();

        records.sort_by(|a, b| b.updated_at.cmp(&a.updated_at));
        records.truncate(limit.clamp(1, 100));
        Ok(records)
    }

    fn exists_in_memory(&self, id: &str) -> bool {
        self.memory
            .lock()
            .map(|entries| entries.iter().any(|entry| entry.client_request_id == id))
            .unwrap_or(false)
    }

    fn upsert_memory(&self, record: ExecutionRecord) {
        if let Ok(mut entries) = self.memory.lock() {
            if let Some(existing) = entries
                .iter_mut()
                .find(|entry| entry.client_request_id == record.client_request_id)
            {
                *existing = record;
                return;
            }
            entries.push_back(record);
            while entries.len() > MAX_MEMORY_RECORDS {
                entries.pop_front();
            }
        }
    }

    fn update_record(&self, ticket: &ExecutionTicket, mutator: impl Fn(&mut ExecutionRecord)) {
        if let Ok(mut entries) = self.memory.lock() {
            if let Some(existing) = entries
                .iter_mut()
                .find(|entry| entry.client_request_id == ticket.client_request_id)
            {
                mutator(existing);
            }
        }
        if ticket.persisted {
            let _ = self.with_persisted_doc_mut(|records| {
                if let Some(existing) = records
                    .iter_mut()
                    .find(|entry| entry.client_request_id == ticket.client_request_id)
                {
                    mutator(existing);
                }
                Ok(())
            });
        }
    }

    fn read_persisted_records(&self) -> Result<Vec<ExecutionRecord>> {
        let path = self.sidecar_path();
        if !path.exists() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(&path).context("Unable to read execution ledger")?;
        if raw.trim().is_empty() {
            return Ok(Vec::new());
        }
        let envelope: SecretEnvelope =
            serde_json::from_str(&raw).context("Invalid execution ledger envelope")?;
        let doc: PersistedLedgerDocument = self.vault.decrypt_sidecar(&envelope)?;
        Ok(doc.records)
    }

    fn with_persisted_doc_mut(
        &self,
        mutate: impl FnOnce(&mut Vec<ExecutionRecord>) -> Result<(), McpToolError>,
    ) -> Result<(), McpToolError> {
        let lock_file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(self.lock_path())
            .map_err(|_| ledger_io_error())?;
        FileExt::lock_exclusive(&lock_file).map_err(|_| ledger_io_error())?;

        let mut records = self.read_persisted_records().unwrap_or_default();
        prune_records(&mut records);
        mutate(&mut records)?;
        prune_records(&mut records);

        let doc = PersistedLedgerDocument {
            version: 1,
            records,
        };
        let envelope = self
            .vault
            .encrypt_sidecar(&doc)
            .map_err(|_| ledger_io_error())?;
        let serialized = serde_json::to_vec(&envelope).map_err(|_| ledger_io_error())?;

        let path = self.sidecar_path();
        let mut atomic = AtomicWriteFile::options()
            .open(&path)
            .map_err(|_| ledger_io_error())?;
        atomic.write_all(&serialized).map_err(|_| ledger_io_error())?;
        atomic.commit().map_err(|_| ledger_io_error())?;
        let _ = harden_private_file(&path);
        Ok(())
    }
}

fn prune_records(records: &mut Vec<ExecutionRecord>) {
    let cutoff = Utc::now() - Duration::days(RETENTION_DAYS);
    records.retain(|record| {
        DateTime::parse_from_rfc3339(&record.updated_at)
            .map(|ts| ts.with_timezone(&Utc) >= cutoff)
            .unwrap_or(true)
    });
    if records.len() > MAX_PERSISTED_RECORDS {
        let excess = records.len() - MAX_PERSISTED_RECORDS;
        records.drain(0..excess);
    }
}

fn duplicate_request_error(client_request_id: &str) -> McpToolError {
    McpToolError::new(
        McpErrorStage::DuplicateRequestId,
        DispatchState::No,
        "duplicateClientRequestId",
        format!(
            "clientRequestId '{client_request_id}' was already recorded; refusing to overwrite or replay automatically"
        ),
        "Call execution_status with this clientRequestId to inspect the existing record, or use a new clientRequestId for a distinct operation.",
    )
    .with_field("clientRequestId")
}

fn ledger_io_error() -> McpToolError {
    McpToolError::new(
        McpErrorStage::InputValidation,
        DispatchState::No,
        "executionLedgerUnavailable",
        "Unable to persist the encrypted execution ledger before dispatching",
        "Check local vault directory permissions and disk space before retrying.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn persisted_ledger_encrypts_at_rest_and_rejects_duplicates() {
        let dir = tempdir().unwrap();
        let vault = Vault::open(dir.path().join("vault")).unwrap();
        let ledger = ExecutionLedger::new(vault.clone());
        let project_id = Uuid::new_v4();

        let ticket = ledger
            .begin_not_started(
                Some("deploy-42"),
                "ssh_run",
                project_id,
                "Staging".into(),
                "staging.example:22".into(),
                "SSH systemctl restart app".into(),
            )
            .unwrap();
        assert!(ticket.persisted);

        // Duplicate clientRequestId must be rejected without overwriting.
        let dup = ledger
            .begin_not_started(
                Some("deploy-42"),
                "ssh_run",
                project_id,
                "Staging".into(),
                "staging.example:22".into(),
                "SSH echo second".into(),
            )
            .err()
            .unwrap();
        assert_eq!(dup.stage, McpErrorStage::DuplicateRequestId);
        assert_eq!(dup.dispatched, DispatchState::No);

        ledger.mark_dispatched(&ticket);

        // On-disk file must be encrypted (plaintext project/action must not appear).
        let on_disk = fs::read_to_string(dir.path().join("vault/execution_ledger.enc.json")).unwrap();
        assert!(!on_disk.contains("deploy-42"));
        assert!(!on_disk.contains("Staging"));
        assert!(!on_disk.contains("systemctl"));

        // A brand-new ledger instance (simulating MCP restart) recovers dispatched_unknown.
        let restarted = ExecutionLedger::new(vault);
        let mut enabled = HashSet::new();
        enabled.insert(project_id);
        let found = restarted
            .query(Some("deploy-42"), None, 10, &enabled)
            .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].state, ExecutionState::DispatchedUnknown);

        // Disabled/deleted projects must be filtered out.
        let empty = HashSet::new();
        assert!(
            restarted
                .query(Some("deploy-42"), None, 10, &empty)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn calls_without_client_request_id_stay_in_memory_only() {
        let dir = tempdir().unwrap();
        let vault = Vault::open(dir.path().join("vault")).unwrap();
        let ledger = ExecutionLedger::new(vault);
        let project_id = Uuid::new_v4();

        let ticket = ledger
            .begin_not_started(
                None,
                "http_send",
                project_id,
                "API".into(),
                "https://api.example".into(),
                "API GET https://api.example/health".into(),
            )
            .unwrap();
        assert!(!ticket.persisted);
        ledger.mark_completed_http(&ticket, 42, 200);
        assert!(!dir.path().join("vault/execution_ledger.enc.json").exists());

        let mut enabled = HashSet::new();
        enabled.insert(project_id);
        let found = ledger
            .query(Some(&ticket.client_request_id), None, 10, &enabled)
            .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].state, ExecutionState::Completed);
        assert_eq!(found[0].http_status, Some(200));
    }
}
