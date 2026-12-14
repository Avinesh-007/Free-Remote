using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;

namespace FreeRemote.Windows.DeskPilot;

public enum CommandLifecycleState
{
    CREATED,
    VALIDATED,
    APPROVAL_REQUIRED,
    APPROVED,
    SENT,
    ACKNOWLEDGED,
    EXECUTING,
    SUCCEEDED,
    FAILED,
    UNKNOWN_OUTCOME,
    RECONCILIATION_REQUIRED,
    CANCELLED
}

public sealed record JournalCommandRecord(
    string CommandId,
    string TaskId,
    string SessionId,
    ulong Sequence,
    string Operation,
    string ArgsHash,
    string RiskLevel,
    CommandLifecycleState Status,
    ulong StateVersion,
    string? ReceiptJson,
    string? ErrorCode,
    string? ErrorMessage,
    string UpdatedUtc
);

/// <summary>
/// Durable SQLite WAL execution journal on the Windows endpoint.
/// Commits command identity and pre-execution state transitions before performing side effects,
/// preventing blind duplicate execution across disconnects or restarts.
/// Contains NO AI planning or orchestration logic.
/// </summary>
public sealed class ExecutionJournal : IDisposable
{
    private readonly string _dbPath;
    private readonly SqliteConnection _connection;
    private readonly object _dbLock = new();

    public string DatabasePath => _dbPath;

    public ExecutionJournal(string? dbPath = null)
    {
        if (string.IsNullOrWhiteSpace(dbPath))
        {
            string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string appDir = Path.Combine(localAppData, "FreeRemote");
            Directory.CreateDirectory(appDir);
            _dbPath = Path.Combine(appDir, "deskpilot_journal.db");
        }
        else
        {
            string? dir = Path.GetDirectoryName(dbPath);
            if (!string.IsNullOrEmpty(dir))
                Directory.CreateDirectory(dir);
            _dbPath = dbPath;
        }

        _connection = new SqliteConnection($"Data Source={_dbPath};Mode=ReadWriteCreate;Cache=Shared");
        _connection.Open();
        InitializeSchema();
    }

    private void InitializeSchema()
    {
        lock (_dbLock)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = """
                PRAGMA journal_mode=WAL;
                PRAGMA synchronous=FULL;
                PRAGMA foreign_keys=ON;

                CREATE TABLE IF NOT EXISTS commands (
                    command_id TEXT PRIMARY KEY,
                    task_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    seq INTEGER NOT NULL,
                    operation TEXT NOT NULL,
                    args_hash TEXT NOT NULL,
                    risk_level TEXT NOT NULL,
                    status TEXT NOT NULL,
                    state_version INTEGER NOT NULL DEFAULT 0,
                    receipt_json TEXT,
                    error_code TEXT,
                    error_message TEXT,
                    updated_utc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts_utc TEXT NOT NULL,
                    command_id TEXT NOT NULL,
                    event TEXT NOT NULL,
                    detail TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_commands_session_seq ON commands(session_id, seq);
                CREATE INDEX IF NOT EXISTS idx_commands_task ON commands(task_id);
                """;
            cmd.ExecuteNonQuery();
        }
    }

    public static string ComputeArgsHash(string argsJson)
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(argsJson));
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    /// <summary>
    /// Marks any commands left EXECUTING or ACKNOWLEDGED from a prior crashed host process as
    /// UNKNOWN_OUTCOME so reconnection reconciliation explicitly inspects them rather than retrying blindly.
    /// </summary>
    public int RecoverAmbiguousInFlightCommands()
    {
        lock (_dbLock)
        {
            using var tx = _connection.BeginTransaction();
            using var selectCmd = _connection.CreateCommand();
            selectCmd.Transaction = tx;
            selectCmd.CommandText = """
                SELECT command_id FROM commands
                WHERE status IN ('ACKNOWLEDGED', 'EXECUTING');
                """;
            var ambiguousIds = new List<string>();
            using (var reader = selectCmd.ExecuteReader())
            {
                while (reader.Read())
                    ambiguousIds.Add(reader.GetString(0));
            }

            if (ambiguousIds.Count == 0)
            {
                tx.Commit();
                return 0;
            }

            string now = DateTime.UtcNow.ToString("O");
            using var upd = _connection.CreateCommand();
            upd.Transaction = tx;
            upd.CommandText = """
                UPDATE commands
                SET status = 'UNKNOWN_OUTCOME',
                    error_code = COALESCE(error_code, 'HOST_INTERRUPTED'),
                    error_message = COALESCE(error_message, 'Process terminated while command was executing; reconciliation required.'),
                    updated_utc = $now
                WHERE status IN ('ACKNOWLEDGED', 'EXECUTING');
                """;
            upd.Parameters.AddWithValue("$now", now);
            upd.ExecuteNonQuery();

            foreach (string cid in ambiguousIds)
            {
                InsertAuditInternal(tx, cid, "CRASH_RECOVERY", "Marked UNKNOWN_OUTCOME after host restart.");
            }

            tx.Commit();
            return ambiguousIds.Count;
        }
    }

    public JournalCommandRecord? TryGetCommand(string commandId)
    {
        lock (_dbLock)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = """
                SELECT command_id, task_id, session_id, seq, operation, args_hash, risk_level,
                       status, state_version, receipt_json, error_code, error_message, updated_utc
                FROM commands
                WHERE command_id = $cid;
                """;
            cmd.Parameters.AddWithValue("$cid", commandId);
            using var reader = cmd.ExecuteReader();
            if (!reader.Read())
                return null;
            return ReadRecord(reader);
        }
    }

    public void RecordValidatedAndExecuting(
        string commandId,
        string taskId,
        string sessionId,
        ulong sequence,
        string operation,
        string argsJson,
        string riskLevel,
        ulong stateVersion)
    {
        string argsHash = ComputeArgsHash(argsJson);
        string now = DateTime.UtcNow.ToString("O");

        lock (_dbLock)
        {
            using var tx = _connection.BeginTransaction();
            using var cmd = _connection.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT INTO commands (
                    command_id, task_id, session_id, seq, operation, args_hash, risk_level,
                    status, state_version, receipt_json, error_code, error_message, updated_utc
                ) VALUES (
                    $cid, $tid, $sid, $seq, $op, $hash, $risk,
                    'EXECUTING', $sv, NULL, NULL, NULL, $now
                )
                ON CONFLICT(command_id) DO UPDATE SET
                    status = 'EXECUTING',
                    state_version = $sv,
                    updated_utc = $now
                WHERE commands.status IN ('CREATED', 'VALIDATED', 'APPROVED', 'SENT', 'ACKNOWLEDGED');
                """;
            cmd.Parameters.AddWithValue("$cid", commandId);
            cmd.Parameters.AddWithValue("$tid", taskId);
            cmd.Parameters.AddWithValue("$sid", sessionId);
            cmd.Parameters.AddWithValue("$seq", (long)sequence);
            cmd.Parameters.AddWithValue("$op", operation);
            cmd.Parameters.AddWithValue("$hash", argsHash);
            cmd.Parameters.AddWithValue("$risk", riskLevel);
            cmd.Parameters.AddWithValue("$sv", (long)stateVersion);
            cmd.Parameters.AddWithValue("$now", now);
            cmd.ExecuteNonQuery();

            InsertAuditInternal(tx, commandId, "EXECUTING", $"op={operation};seq={sequence};sv={stateVersion}");
            tx.Commit();
        }
    }

    public void RecordOutcome(
        string commandId,
        CommandLifecycleState outcome,
        ulong stateVersion,
        string? receiptJson,
        string? errorCode = null,
        string? errorMessage = null)
    {
        string now = DateTime.UtcNow.ToString("O");
        lock (_dbLock)
        {
            using var tx = _connection.BeginTransaction();
            using var cmd = _connection.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                UPDATE commands
                SET status = $status,
                    state_version = $sv,
                    receipt_json = $receipt,
                    error_code = $errCode,
                    error_message = $errMsg,
                    updated_utc = $now
                WHERE command_id = $cid;
                """;
            cmd.Parameters.AddWithValue("$status", outcome.ToString());
            cmd.Parameters.AddWithValue("$sv", (long)stateVersion);
            cmd.Parameters.AddWithValue("$receipt", (object?)receiptJson ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$errCode", (object?)errorCode ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$errMsg", (object?)errorMessage ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$now", now);
            cmd.Parameters.AddWithValue("$cid", commandId);
            cmd.ExecuteNonQuery();

            InsertAuditInternal(tx, commandId, outcome.ToString(), errorMessage ?? "completed");
            tx.Commit();
        }
    }

    public bool TryCancelCommand(string commandId, string reason)
    {
        string now = DateTime.UtcNow.ToString("O");
        lock (_dbLock)
        {
            using var tx = _connection.BeginTransaction();
            using var cmd = _connection.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                UPDATE commands
                SET status = 'CANCELLED',
                    error_code = 'CANCELLED',
                    error_message = $reason,
                    updated_utc = $now
                WHERE command_id = $cid
                  AND status NOT IN ('SUCCEEDED', 'FAILED', 'CANCELLED');
                """;
            cmd.Parameters.AddWithValue("$reason", reason);
            cmd.Parameters.AddWithValue("$now", now);
            cmd.Parameters.AddWithValue("$cid", commandId);
            int affected = cmd.ExecuteNonQuery();
            if (affected > 0)
            {
                InsertAuditInternal(tx, commandId, "CANCELLED", reason);
            }
            tx.Commit();
            return affected > 0;
        }
    }

    public List<JournalCommandRecord> GetSessionCommands(string sessionId, int limit = 64)
    {
        var list = new List<JournalCommandRecord>();
        lock (_dbLock)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = """
                SELECT command_id, task_id, session_id, seq, operation, args_hash, risk_level,
                       status, state_version, receipt_json, error_code, error_message, updated_utc
                FROM commands
                WHERE session_id = $sid OR $sid = '*'
                ORDER BY seq DESC
                LIMIT $lim;
                """;
            cmd.Parameters.AddWithValue("$sid", sessionId);
            cmd.Parameters.AddWithValue("$lim", limit);
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
                list.Add(ReadRecord(reader));
        }
        return list;
    }

    public ulong GetHighestSequence(string sessionId)
    {
        lock (_dbLock)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = """
                SELECT COALESCE(MAX(seq), 0)
                FROM commands
                WHERE session_id = $sid OR $sid = '*';
                """;
            cmd.Parameters.AddWithValue("$sid", sessionId);
            object? result = cmd.ExecuteScalar();
            return result is long v && v > 0 ? (ulong)v : 0UL;
        }
    }

    private static JournalCommandRecord ReadRecord(SqliteDataReader reader)
    {
        string rawStatus = reader.GetString(7);
        if (!Enum.TryParse<CommandLifecycleState>(rawStatus, out var parsedStatus))
            parsedStatus = CommandLifecycleState.UNKNOWN_OUTCOME;

        return new JournalCommandRecord(
            CommandId: reader.GetString(0),
            TaskId: reader.GetString(1),
            SessionId: reader.GetString(2),
            Sequence: (ulong)reader.GetInt64(3),
            Operation: reader.GetString(4),
            ArgsHash: reader.GetString(5),
            RiskLevel: reader.GetString(6),
            Status: parsedStatus,
            StateVersion: (ulong)reader.GetInt64(8),
            ReceiptJson: reader.IsDBNull(9) ? null : reader.GetString(9),
            ErrorCode: reader.IsDBNull(10) ? null : reader.GetString(10),
            ErrorMessage: reader.IsDBNull(11) ? null : reader.GetString(11),
            UpdatedUtc: reader.GetString(12)
        );
    }

    private void InsertAuditInternal(SqliteTransaction tx, string commandId, string eventName, string detail)
    {
        using var audit = _connection.CreateCommand();
        audit.Transaction = tx;
        audit.CommandText = """
            INSERT INTO audit_log (ts_utc, command_id, event, detail)
            VALUES ($ts, $cid, $ev, $dt);
            """;
        audit.Parameters.AddWithValue("$ts", DateTime.UtcNow.ToString("O"));
        audit.Parameters.AddWithValue("$cid", commandId);
        audit.Parameters.AddWithValue("$ev", eventName);
        audit.Parameters.AddWithValue("$dt", detail);
        audit.ExecuteNonQuery();
    }

    public void Dispose()
    {
        lock (_dbLock)
        {
            _connection.Dispose();
        }
    }
}
