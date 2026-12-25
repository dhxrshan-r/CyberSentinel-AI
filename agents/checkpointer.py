"""Durable SQLite LangGraph Checkpointer backed by sentinel.db for restart-safe workflow recovery."""

from __future__ import annotations

import os
import sqlite3
from collections.abc import Iterator, Sequence
from contextlib import closing
from pathlib import Path
from typing import Any, Optional

from langchain_core.runnables import RunnableConfig
from langgraph.checkpoint.base import (
    WRITES_IDX_MAP,
    BaseCheckpointSaver,
    ChannelVersions,
    Checkpoint,
    CheckpointMetadata,
    CheckpointTuple,
    get_checkpoint_id,
    get_checkpoint_metadata,
)
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer

ROOT = Path(__file__).resolve().parent.parent


def _resolve_db(db_path: Optional[Path] = None) -> Path:
    if db_path is not None:
        return db_path
    return Path(os.getenv("CYBER_DB", str(ROOT / "sentinel.db")))


class SQLiteCheckpointSaver(BaseCheckpointSaver[str]):
    """Persistent LangGraph checkpointer storing checkpoints, blobs, and pending writes in SQLite."""

    def __init__(self, db_path: Optional[Path] = None) -> None:
        # Allow all project modules while keeping JsonPlusSerializer safe
        super().__init__(serde=JsonPlusSerializer())
        self.db_path = _resolve_db(db_path)
        self._init_tables()

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        return sqlite3.connect(self.db_path, timeout=20)

    def _init_tables(self) -> None:
        with closing(self._connect()) as conn:
            with conn:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS lg_checkpoints (
                        thread_id TEXT NOT NULL,
                        checkpoint_ns TEXT NOT NULL,
                        checkpoint_id TEXT NOT NULL,
                        parent_checkpoint_id TEXT,
                        checkpoint_type TEXT NOT NULL,
                        checkpoint_data BLOB NOT NULL,
                        metadata_type TEXT NOT NULL,
                        metadata_data BLOB NOT NULL,
                        PRIMARY KEY (thread_id, checkpoint_ns, checkpoint_id)
                    );
                    CREATE TABLE IF NOT EXISTS lg_blobs (
                        thread_id TEXT NOT NULL,
                        checkpoint_ns TEXT NOT NULL,
                        channel TEXT NOT NULL,
                        version TEXT NOT NULL,
                        blob_type TEXT NOT NULL,
                        blob_data BLOB NOT NULL,
                        PRIMARY KEY (thread_id, checkpoint_ns, channel, version)
                    );
                    CREATE TABLE IF NOT EXISTS lg_writes (
                        thread_id TEXT NOT NULL,
                        checkpoint_ns TEXT NOT NULL,
                        checkpoint_id TEXT NOT NULL,
                        task_id TEXT NOT NULL,
                        write_idx INTEGER NOT NULL,
                        channel TEXT NOT NULL,
                        value_type TEXT NOT NULL,
                        value_data BLOB NOT NULL,
                        task_path TEXT NOT NULL DEFAULT '',
                        PRIMARY KEY (thread_id, checkpoint_ns, checkpoint_id, task_id, write_idx)
                    );
                    """
                )

    def _load_blobs(self, conn: sqlite3.Connection, thread_id: str, checkpoint_ns: str, versions: ChannelVersions) -> dict[str, Any]:
        values: dict[str, Any] = {}
        for channel, ver in versions.items():
            row = conn.execute(
                "SELECT blob_type, blob_data FROM lg_blobs WHERE thread_id=? AND checkpoint_ns=? AND channel=? AND version=?",
                (thread_id, checkpoint_ns, str(channel), str(ver)),
            ).fetchone()
            if row and row[0] != "empty":
                values[channel] = self.serde.loads_typed((row[0], row[1]))
        return values

    def _load_writes(self, conn: sqlite3.Connection, thread_id: str, checkpoint_ns: str, checkpoint_id: str) -> list[tuple[str, str, Any]]:
        rows = conn.execute(
            "SELECT task_id, channel, value_type, value_data FROM lg_writes "
            "WHERE thread_id=? AND checkpoint_ns=? AND checkpoint_id=? ORDER BY write_idx ASC",
            (thread_id, checkpoint_ns, checkpoint_id),
        ).fetchall()
        return [(r[0], r[1], self.serde.loads_typed((r[2], r[3]))) for r in rows]

    def get_tuple(self, config: RunnableConfig) -> CheckpointTuple | None:
        thread_id = str(config["configurable"]["thread_id"])
        checkpoint_ns = str(config["configurable"].get("checkpoint_ns", ""))
        checkpoint_id = get_checkpoint_id(config)

        with closing(self._connect()) as conn:
            if checkpoint_id:
                row = conn.execute(
                    "SELECT checkpoint_id, parent_checkpoint_id, checkpoint_type, checkpoint_data, metadata_type, metadata_data "
                    "FROM lg_checkpoints WHERE thread_id=? AND checkpoint_ns=? AND checkpoint_id=?",
                    (thread_id, checkpoint_ns, checkpoint_id),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT checkpoint_id, parent_checkpoint_id, checkpoint_type, checkpoint_data, metadata_type, metadata_data "
                    "FROM lg_checkpoints WHERE thread_id=? AND checkpoint_ns=? ORDER BY checkpoint_id DESC LIMIT 1",
                    (thread_id, checkpoint_ns),
                ).fetchone()

            if not row:
                return None

            cid, parent_cid, ck_t, ck_d, md_t, md_d = row
            checkpoint_: Checkpoint = self.serde.loads_typed((ck_t, ck_d))
            metadata: CheckpointMetadata = self.serde.loads_typed((md_t, md_d))
            blobs = self._load_blobs(conn, thread_id, checkpoint_ns, checkpoint_["channel_versions"])
            writes = self._load_writes(conn, thread_id, checkpoint_ns, cid)

            return CheckpointTuple(
                config={
                    "configurable": {
                        "thread_id": thread_id,
                        "checkpoint_ns": checkpoint_ns,
                        "checkpoint_id": cid,
                    }
                },
                checkpoint={**checkpoint_, "channel_values": blobs},
                metadata=metadata,
                pending_writes=writes,
                parent_config=(
                    {
                        "configurable": {
                            "thread_id": thread_id,
                            "checkpoint_ns": checkpoint_ns,
                            "checkpoint_id": parent_cid,
                        }
                    }
                    if parent_cid
                    else None
                ),
            )

    def list(
        self,
        config: RunnableConfig | None,
        *,
        filter: dict[str, Any] | None = None,
        before: RunnableConfig | None = None,
        limit: int | None = None,
    ) -> Iterator[CheckpointTuple]:
        thread_id = str(config["configurable"]["thread_id"]) if config else None
        checkpoint_ns = str(config["configurable"].get("checkpoint_ns")) if config and "checkpoint_ns" in config["configurable"] else None
        before_id = get_checkpoint_id(before) if before else None

        sql = "SELECT thread_id, checkpoint_ns, checkpoint_id, parent_checkpoint_id, checkpoint_type, checkpoint_data, metadata_type, metadata_data FROM lg_checkpoints"
        clauses = []
        params: list[Any] = []
        if thread_id is not None:
            clauses.append("thread_id=?")
            params.append(thread_id)
        if checkpoint_ns is not None:
            clauses.append("checkpoint_ns=?")
            params.append(checkpoint_ns)
        if before_id is not None:
            clauses.append("checkpoint_id < ?")
            params.append(before_id)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY checkpoint_id DESC"

        count = 0
        with closing(self._connect()) as conn:
            for row in conn.execute(sql, params).fetchall():
                tid, cns, cid, parent_cid, ck_t, ck_d, md_t, md_d = row
                metadata = self.serde.loads_typed((md_t, md_d))
                if filter and not all(metadata.get(k) == v for k, v in filter.items()):
                    continue
                if limit is not None and count >= limit:
                    break
                count += 1
                checkpoint_ = self.serde.loads_typed((ck_t, ck_d))
                blobs = self._load_blobs(conn, tid, cns, checkpoint_["channel_versions"])
                writes = self._load_writes(conn, tid, cns, cid)
                yield CheckpointTuple(
                    config={"configurable": {"thread_id": tid, "checkpoint_ns": cns, "checkpoint_id": cid}},
                    checkpoint={**checkpoint_, "channel_values": blobs},
                    metadata=metadata,
                    parent_config=(
                        {"configurable": {"thread_id": tid, "checkpoint_ns": cns, "checkpoint_id": parent_cid}}
                        if parent_cid
                        else None
                    ),
                    pending_writes=writes,
                )

    def put(
        self,
        config: RunnableConfig,
        checkpoint: Checkpoint,
        metadata: CheckpointMetadata,
        new_versions: ChannelVersions,
    ) -> RunnableConfig:
        c = checkpoint.copy()
        thread_id = str(config["configurable"]["thread_id"])
        checkpoint_ns = str(config["configurable"].get("checkpoint_ns", ""))
        parent_cid = config["configurable"].get("checkpoint_id")
        values: dict[str, Any] = c.pop("channel_values")  # type: ignore[misc]

        ck_t, ck_d = self.serde.dumps_typed(c)
        md_t, md_d = self.serde.dumps_typed(get_checkpoint_metadata(config, metadata))

        with closing(self._connect()) as conn:
            with conn:
                for channel, ver in new_versions.items():
                    if channel in values:
                        bt, bd = self.serde.dumps_typed(values[channel])
                    else:
                        bt, bd = "empty", b""
                    conn.execute(
                        "INSERT OR REPLACE INTO lg_blobs VALUES(?,?,?,?,?,?)",
                        (thread_id, checkpoint_ns, str(channel), str(ver), bt, bd),
                    )
                conn.execute(
                    "INSERT OR REPLACE INTO lg_checkpoints VALUES(?,?,?,?,?,?,?,?)",
                    (thread_id, checkpoint_ns, checkpoint["id"], parent_cid, ck_t, ck_d, md_t, md_d),
                )
        return {
            "configurable": {
                "thread_id": thread_id,
                "checkpoint_ns": checkpoint_ns,
                "checkpoint_id": checkpoint["id"],
            }
        }

    def put_writes(
        self,
        config: RunnableConfig,
        writes: Sequence[tuple[str, Any]],
        task_id: str,
        task_path: str = "",
    ) -> None:
        thread_id = str(config["configurable"]["thread_id"])
        checkpoint_ns = str(config["configurable"].get("checkpoint_ns", ""))
        checkpoint_id = str(config["configurable"]["checkpoint_id"])

        with closing(self._connect()) as conn:
            with conn:
                for idx, (channel, value) in enumerate(writes):
                    w_idx = WRITES_IDX_MAP.get(channel, idx)
                    if w_idx >= 0:
                        existing = conn.execute(
                            "SELECT 1 FROM lg_writes WHERE thread_id=? AND checkpoint_ns=? AND checkpoint_id=? AND task_id=? AND write_idx=?",
                            (thread_id, checkpoint_ns, checkpoint_id, task_id, w_idx),
                        ).fetchone()
                        if existing:
                            continue
                    vt, vd = self.serde.dumps_typed(value)
                    conn.execute(
                        "INSERT OR REPLACE INTO lg_writes VALUES(?,?,?,?,?,?,?,?,?)",
                        (thread_id, checkpoint_ns, checkpoint_id, task_id, w_idx, channel, vt, vd, task_path),
                    )

    def delete_thread(self, thread_id: str) -> None:
        with closing(self._connect()) as conn:
            with conn:
                conn.execute("DELETE FROM lg_checkpoints WHERE thread_id=?", (thread_id,))
                conn.execute("DELETE FROM lg_blobs WHERE thread_id=?", (thread_id,))
                conn.execute("DELETE FROM lg_writes WHERE thread_id=?", (thread_id,))
