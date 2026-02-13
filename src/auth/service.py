"""Auth business logic."""
import bcrypt
import jwt
from datetime import datetime, timedelta, timezone

class AuthService:
    def __init__(self, user_repo, token_store, private_key, public_key):
        self.users = user_repo
        self.tokens = token_store
        self.private_key = private_key
        self.public_key = public_key

    async def register(self, email: str, password: str, name: str):
        hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt())
        return await self.users.create(email=email, password_hash=hashed, name=name)

    async def authenticate(self, email: str, password: str):
        user = await self.users.get_by_email(email)
        if user and bcrypt.checkpw(password.encode(), user.password_hash):
            return user
        return None

    def create_tokens(self, user) -> dict:
        now = datetime.now(timezone.utc)
        access = jwt.encode(
            {"sub": str(user.id), "role": user.role, "exp": now + timedelta(minutes=15)},
            self.private_key, algorithm="RS256",
        )
        refresh = jwt.encode(
            {"sub": str(user.id), "type": "refresh", "exp": now + timedelta(days=7)},
            self.private_key, algorithm="RS256",
        )
        return {"access_token": access, "refresh_token": refresh, "token_type": "bearer"}

    async def refresh_tokens(self, refresh_token: str):
        if await self.tokens.is_blacklisted(refresh_token):
            raise ValueError("Token blacklisted")
        payload = jwt.decode(refresh_token, self.public_key, algorithms=["RS256"])
        user = await self.users.get_by_id(payload["sub"])
        await self.tokens.blacklist(refresh_token)
        return self.create_tokens(user)

    async def blacklist_token(self, token: str):
        await self.tokens.blacklist(token)
