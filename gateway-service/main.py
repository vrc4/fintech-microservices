from fastapi import FastAPI, HTTPException, status, Header
from pydantic import BaseModel
import httpx
import jwt

app = FastAPI(title="API Gateway")

# ----------------------------
# Config
# ----------------------------
AUTH_SERVICE_URL = "http://localhost:8001"
ACCOUNT_SERVICE_URL = "http://localhost:8002"
SECRET_KEY = "supersecretkey"   # Must match Auth Service
ALGORITHM = "HS256"

# ----------------------------
# Pydantic models
# ----------------------------
class AuthRequest(BaseModel):
    username: str
    password: str

class TokenRequest(BaseModel):
    token: str

# ----------------------------
# JWT Helpers
# ----------------------------
def verify_token(token: str):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload.get("sub")
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")

# ----------------------------
# Auth Endpoints (forward to Auth Service)
# ----------------------------
@app.post("/signup")
async def signup(payload: AuthRequest):
    async with httpx.AsyncClient() as client:
        response = await client.post(f"{AUTH_SERVICE_URL}/signup", json=payload.dict())
    return response.json()

@app.post("/login")
async def login(payload: AuthRequest):
    async with httpx.AsyncClient() as client:
        response = await client.post(f"{AUTH_SERVICE_URL}/login", json=payload.dict())
    return response.json()

# ----------------------------
# Account Endpoints (require token in request)
# ----------------------------
@app.post("/account/create")
async def create_account(payload: TokenRequest):
    verify_token(payload.token)
    async with httpx.AsyncClient() as client:
        response = await client.post(
            f"{ACCOUNT_SERVICE_URL}/account/create",
            json={"token": payload.token}
        )
    return response.json()

@app.get("/account/balance")
async def get_balance(token: str):
    verify_token(token)
    async with httpx.AsyncClient() as client:
        response = await client.get(
            f"{ACCOUNT_SERVICE_URL}/account/balance",
            params={"token": token}
        )
    return response.json()