from app.services.test_service.protokol_olcum import HandshakeMetrics as HM


class DHTestService(HM):
    def __init__(self):
        super().__init__("DH")