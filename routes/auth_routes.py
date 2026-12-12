from datetime import datetime, timezone
import json
import secrets
from urllib.parse import urlencode
import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.orm import Session

from auth import (
    verify_password, hash_password, create_access_token,
    get_current_user, require_roles, record_audit
)
from config import GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, GOOGLE_REDIRECT_URI, ENVIRONMENT
from database import get_db
from models import User, Role
from schemas import LoginRequest, RegisterRequest, GoogleDemoLoginRequest, UserCreateRequest, UserUpdateRequest

router = APIRouter(prefix="/api", tags=["Authentication & Users"])


@router.post("/auth/login")
def login(req: LoginRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == req.username).first()
    if not user or not verify_password(req.password, user.hashed_password):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password")
    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="User account is disabled")

    user.last_login = datetime.now(timezone.utc)
    db.commit()

    role_name = user.role.name if user.role else "viewer"
    token = create_access_token({"sub": user.username, "role": role_name})
    record_audit(db, actor=user.username, action="USER_LOGIN", resource_type="auth", user_id=user.id)

    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "id": user.id,
            "username": user.username,
            "email": user.email,
            "full_name": user.full_name,
            "role": role_name,
        },
    }


def _issue_auth_payload(user: User, db: Session, action: str) -> dict:
    user.last_login = datetime.now(timezone.utc)
    db.commit()
    role_name = user.role.name if user.role else "analyst"
    token = create_access_token({"sub": user.username, "role": role_name})
    record_audit(db, actor=user.username, action=action, resource_type="auth", user_id=user.id)
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "id": user.id,
            "username": user.username,
            "email": user.email,
            "full_name": user.full_name,
            "role": role_name,
        },
    }


@router.post("/auth/register")
def register(req: RegisterRequest, db: Session = Depends(get_db)):
    uname = req.username.strip()
    email = req.email.strip().lower()
    if db.query(User).filter((User.username == uname) | (User.email == email)).first():
        raise HTTPException(status_code=400, detail="Username or email already exists")

    role = db.query(Role).filter(Role.name == "analyst").first() or db.query(Role).first()
    user = User(
        username=uname,
        email=email,
        full_name=req.full_name.strip(),
        hashed_password=hash_password(req.password),
        role_id=role.id if role else None,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return _issue_auth_payload(user, db, "USER_REGISTERED")


@router.get("/auth/google/status")
def google_oauth_status():
    return {
        "configured": bool(GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET),
        "redirect_uri": GOOGLE_REDIRECT_URI,
    }


@router.get("/auth/google/login")
def google_oauth_login():
    if not (GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET):
        raise HTTPException(status_code=501, detail="Google OAuth is not configured on server")
    params = urlencode({
        "client_id": GOOGLE_CLIENT_ID,
        "redirect_uri": GOOGLE_REDIRECT_URI,
        "response_type": "code",
        "scope": "openid email profile",
        "access_type": "offline",
        "prompt": "select_account",
    })
    return RedirectResponse(f"https://accounts.google.com/o/oauth2/v2/auth?{params}")


@router.get("/auth/google/callback")
async def google_oauth_callback(code: str = Query(...), db: Session = Depends(get_db)):
    if not (GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET):
        raise HTTPException(status_code=501, detail="Google OAuth is not configured")

    async with httpx.AsyncClient(timeout=15.0) as client:
        token_res = await client.post(
            "https://oauth2.googleapis.com/token",
            data={
                "code": code,
                "client_id": GOOGLE_CLIENT_ID,
                "client_secret": GOOGLE_CLIENT_SECRET,
                "redirect_uri": GOOGLE_REDIRECT_URI,
                "grant_type": "authorization_code",
            },
        )
        if token_res.status_code != 200:
            raise HTTPException(
                status_code=400,
                detail=f"Failed to exchange Google OAuth code: {token_res.text}",
            )
        access_token = token_res.json().get("access_token")
        info_res = await client.get(
            "https://www.googleapis.com/oauth2/v2/userinfo",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        if info_res.status_code != 200:
            raise HTTPException(status_code=400, detail="Failed to fetch Google user profile")
        profile = info_res.json()

    email = (profile.get("email") or "").strip().lower()
    full_name = (profile.get("name") or email.split("@")[0]).strip()
    if not email:
        raise HTTPException(status_code=400, detail="Google account did not provide an email")

    user = db.query(User).filter(User.email == email).first()
    if not user:
        base_uname = email.split("@")[0].replace(".", "_")[:40] or "google_user"
        uname = base_uname
        suffix = 1
        while db.query(User).filter(User.username == uname).first():
            uname = f"{base_uname}_{suffix}"
            suffix += 1
        role = db.query(Role).filter(Role.name == "analyst").first() or db.query(Role).first()
        user = User(
            username=uname,
            email=email,
            full_name=full_name,
            hashed_password=hash_password(secrets.token_urlsafe(24)),
            role_id=role.id if role else None,
        )
        db.add(user)
        db.commit()
        db.refresh(user)

    payload = _issue_auth_payload(user, db, "USER_GOOGLE_LOGIN")
    token_json = json.dumps(payload["access_token"])
    user_json = json.dumps(payload["user"])
    return HTMLResponse(
        f"""<!DOCTYPE html><html><body><script>
        localStorage.setItem("cg_token", {token_json});
        localStorage.setItem("cg_user", JSON.stringify({user_json}));
        window.location.href = "/";
        </script></body></html>"""
    )


@router.post("/auth/google/demo")
def google_demo_login(req: GoogleDemoLoginRequest, db: Session = Depends(get_db)):
    if ENVIRONMENT == "production":
        raise HTTPException(status_code=403, detail="Local Google sign-in is disabled in production")
    email = req.email.strip().lower()
    full_name = req.full_name.strip()
    user = db.query(User).filter(User.email == email).first()
    if not user:
        base_uname = email.split("@")[0].replace(".", "_")[:40] or "google_user"
        uname = base_uname
        suffix = 1
        while db.query(User).filter(User.username == uname).first():
            uname = f"{base_uname}_{suffix}"
            suffix += 1
        role = db.query(Role).filter(Role.name == "analyst").first() or db.query(Role).first()
        user = User(
            username=uname,
            email=email,
            full_name=full_name,
            hashed_password=hash_password(secrets.token_urlsafe(24)),
            role_id=role.id if role else None,
        )
        db.add(user)
        db.commit()
        db.refresh(user)
    return _issue_auth_payload(user, db, "USER_GOOGLE_LOGIN")


@router.get("/auth/me")
def get_me(current_user: User = Depends(get_current_user)):
    return {
        "id": current_user.id,
        "username": current_user.username,
        "email": current_user.email,
        "full_name": current_user.full_name,
        "role": current_user.role.name if current_user.role else "viewer",
        "last_login": current_user.last_login.isoformat() if current_user.last_login else None,
    }


@router.get("/users")
def list_users(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(["admin", "analyst", "responder", "viewer"])),
):
    users = db.query(User).all()
    return [
        {
            "id": u.id,
            "username": u.username,
            "email": u.email,
            "full_name": u.full_name,
            "role": u.role.name if u.role else "viewer",
            "is_active": u.is_active,
            "last_login": u.last_login.isoformat() if u.last_login else None,
        }
        for u in users
    ]


@router.post("/users")
def create_user(
    req: UserCreateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(["admin"])),
):
    if db.query(User).filter((User.username == req.username) | (User.email == req.email)).first():
        raise HTTPException(status_code=400, detail="Username or email already exists")

    role = db.query(Role).filter(Role.name == req.role_name).first()
    if not role:
        raise HTTPException(status_code=400, detail="Invalid role specified")

    user = User(
        username=req.username,
        email=req.email,
        full_name=req.full_name,
        hashed_password=hash_password(req.password),
        role_id=role.id,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    record_audit(
        db, actor=current_user.username, action="USER_CREATED",
        resource_type="user", resource_id=str(user.id),
        details=f"Created user {user.username} with role {req.role_name}",
        user_id=current_user.id,
    )
    return {"id": user.id, "username": user.username, "role": req.role_name}


@router.patch("/users/{user_id}")
def update_user(
    user_id: int,
    req: UserUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(["admin"])),
):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    if req.full_name is not None:
        user.full_name = req.full_name
    if req.is_active is not None:
        user.is_active = req.is_active
    if req.role_name is not None:
        role = db.query(Role).filter(Role.name == req.role_name).first()
        if not role:
            raise HTTPException(status_code=400, detail="Invalid role")
        user.role_id = role.id
    db.commit()
    record_audit(
        db, actor=current_user.username, action="USER_UPDATED",
        resource_type="user", resource_id=str(user.id),
        details=f"Updated user {user.username}", user_id=current_user.id,
    )
    return {"status": "updated", "id": user.id}
