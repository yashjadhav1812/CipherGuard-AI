from typing import Optional, List, Any
from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=2, max_length=64)
    password: str = Field(..., min_length=4, max_length=128)


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64)
    email: str = Field(..., min_length=5, max_length=120)
    full_name: str = Field(..., min_length=2, max_length=120)
    password: str = Field(..., min_length=6, max_length=128)


class GoogleDemoLoginRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=120)
    full_name: str = Field(..., min_length=2, max_length=120)


class UserCreateRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64)
    email: str = Field(..., min_length=5, max_length=120)
    full_name: str = Field(..., min_length=2, max_length=120)
    password: str = Field(..., min_length=6, max_length=128)
    role_name: str = Field(default="analyst")


class UserUpdateRequest(BaseModel):
    full_name: Optional[str] = None
    role_name: Optional[str] = None
    is_active: Optional[bool] = None


class EndpointIsolationRequest(BaseModel):
    isolate: bool
    reason: str = Field(..., min_length=5, max_length=300)
    approved_by_human: bool = Field(default=False)


class IncidentCreateRequest(BaseModel):
    title: str = Field(..., min_length=3, max_length=200)
    severity: str = Field(..., pattern="^(Critical|High|Medium|Low)$")
    endpoint_id: Optional[int] = None
    assigned_to: str = Field(default="SOC Tier-1")
    evidence: List[str] = Field(default_factory=list)


class IncidentUpdateRequest(BaseModel):
    status: Optional[str] = Field(default=None, pattern="^(Open|Investigating|Contained|Resolved)$")
    assigned_to: Optional[str] = None
    note: Optional[str] = None
    approved_by_human: bool = False


class QuarantineActionRequest(BaseModel):
    action: str = Field(..., pattern="^(restore|purge)$")
    reason: str = Field(..., min_length=5, max_length=300)
    approved_by_human: bool = Field(default=False)


class DetectionRuleUpdateRequest(BaseModel):
    enabled: Optional[bool] = None
    threshold: Optional[float] = Field(default=None, ge=1.0, le=10000.0)
    severity: Optional[str] = None


class SimulationStartRequest(BaseModel):
    scenario_key: str = Field(..., min_length=3, max_length=64)


class CopilotQueryRequest(BaseModel):
    query: str = Field(..., min_length=2, max_length=1000)


class BehavioralIngestRequest(BaseModel):
    endpoint_id: int
    event_type: str
    process_name: str
    parent_process: str = "explorer.exe"
    command_line: str = ""
    target_path: str = ""
    files_affected: int = 1
    entropy_delta: float = 0.0
