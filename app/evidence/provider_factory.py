
from app.models.request import OperatingSystem


class ProviderFactory:

    def __init__(self, linux_provider, windows_provider):
        self.linux_provider = linux_provider
        self.windows_provider = windows_provider

    def __call__(self, operating_system):
        if operating_system == OperatingSystem.LINUX:
            return self.linux_provider

        if operating_system == OperatingSystem.WINDOWS:
            return self.windows_provider

        raise ValueError(
            f"Unsupported operating system: {operating_system}"
        )
