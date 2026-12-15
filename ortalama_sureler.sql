SELECT
    method,
    AVG(keygen_ms) AS ortalama_anahtar_uretme_ms,
    AVG(handshake_ms) AS ortalama_handshake_ms,
    AVG(total_payload_bytes) AS ortalama_paket_byte,
    COUNT(*) AS olcum_sayisi
FROM handshake_metrics
GROUP BY method
HAVING COUNT(*) >= 10;