import threading
from datetime import datetime, timezone
import pandas as pd


from app.config.database import getDatabase


class HandshakeMetrics:
    TABLE_SQL = """
        CREATE TABLE IF NOT EXISTS handshake_metrics (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            method VARCHAR(16) NOT NULL,
            keygen_ms DOUBLE NOT NULL,
            handshake_ms DOUBLE NOT NULL,
            server_pub_bytes BIGINT NOT NULL,
            client_payload_bytes BIGINT NOT NULL,
            total_payload_bytes BIGINT NOT NULL,
            created_at TIMESTAMP NOT NULL
                DEFAULT CURRENT_TIMESTAMP
        )
    """

    INSERT_SQL = """
        INSERT INTO handshake_metrics
        (method, keygen_ms, handshake_ms, server_pub_bytes,
         client_payload_bytes, total_payload_bytes, created_at)
        VALUES (%s, %s, %s, %s, %s, %s, %s)
    """

    def __init__(self, method):
        self.method = method.upper()
        self.rows = []
        self.lock = threading.Lock()
        self._create_table()

    @staticmethod
    def _byte_length(value):
        if value is None:
            return 0
        if isinstance(value, str):
            return len(value.encode("utf-8"))
        return len(value)

    def _create_table(self):
        db = getDatabase()
        cursor = db.cursor()
        try:
            cursor.execute(self.TABLE_SQL)
            db.commit()
        finally:
            cursor.close()
            db.close()

    def save(
        self,
        keygen_ms,
        handshake_ms,
        server_public_key,
        client_payload,
    ):
        server_bytes = self._byte_length(server_public_key)
        client_bytes = self._byte_length(client_payload)

        row = {
            "method": self.method,
            "keygen_ms": round(float(keygen_ms), 2),
            "handshake_ms": round(float(handshake_ms), 2),
            "server_pub_bytes": server_bytes,
            "client_payload_bytes": client_bytes,
            "total_payload_bytes": server_bytes + client_bytes,
            "created_at": datetime.now(timezone.utc).replace(tzinfo=None),
        }

        with self.lock:
            self.rows.append(row)

        db = getDatabase()
        cursor = db.cursor()
        try:
            cursor.execute(self.INSERT_SQL, (
                row["method"],
                row["keygen_ms"],
                row["handshake_ms"],
                row["server_pub_bytes"],
                row["client_payload_bytes"],
                row["total_payload_bytes"],
                row["created_at"],
            ))
            db.commit()
        finally:
            cursor.close()
            db.close()

        return row

    def get_rows(self):
        with self.lock:
            return [dict(row) for row in self.rows]

    def as_table(self):
        return pd.DataFrame(self.get_rows())

