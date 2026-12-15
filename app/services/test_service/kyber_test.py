from app.services.test_service.protokol_olcum import HandshakeMetrics as HM


class KyberTestService(HM):
    def __init__(self):
        super().__init__("KYBER")