# JWT Auth Architecture

## Components
- AuthService: handles login/register/refresh
- TokenManager: JWT creation, validation, blacklisting
- UserRepository: database access layer
- RateLimiter: Redis-based request throttling

## Flow
1. POST /auth/register → hash password, store user, return tokens
2. POST /auth/login → verify credentials, return access + refresh tokens
3. POST /auth/refresh → validate refresh token, return new access token
4. POST /auth/logout → blacklist current tokens
