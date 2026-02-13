"""FastAPI auth router."""
from fastapi import APIRouter, Depends, HTTPException, status
from .schemas import LoginRequest, RegisterRequest, TokenResponse
from .service import AuthService

router = APIRouter(prefix="/auth", tags=["auth"])

@router.post("/register", response_model=TokenResponse)
async def register(req: RegisterRequest, svc: AuthService = Depends()):
    user = await svc.register(req.email, req.password, req.name)
    return svc.create_tokens(user)

@router.post("/login", response_model=TokenResponse)
async def login(req: LoginRequest, svc: AuthService = Depends()):
    user = await svc.authenticate(req.email, req.password)
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)
    return svc.create_tokens(user)

@router.post("/refresh", response_model=TokenResponse)
async def refresh(refresh_token: str, svc: AuthService = Depends()):
    return await svc.refresh_tokens(refresh_token)

@router.post("/logout")
async def logout(token: str, svc: AuthService = Depends()):
    await svc.blacklist_token(token)
    return {"status": "logged out"}
