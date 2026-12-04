"""Docker-isolated CodeAct execution. No generated code runs on the host."""

from .host import CodeActSandbox

__all__ = ["CodeActSandbox"]
