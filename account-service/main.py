from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
import jwt

app = FastAPI()

SECRET_KEY = "supersecretkey"
ALGORITHM = "HS256"

# In-memory accounts
accounts = {}

class CreateAccountRequest(BaseModel):
    token: str

class BalanceRequest(BaseModel):
    token: str

@app.post("/account/create")
def create_account(request: CreateAccountRequest):
    try:
        payload = jwt.decode(request.token, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub")

        # prevent duplicate accounts per user
        for acc in accounts.values():
            if acc["owner"] == username:
                raise HTTPException(status_code=400, detail="Account already exists")

        account_id = str(len(accounts) + 1)
        accounts[account_id] = {"owner": username, "balance": 0.0}
        return {"account_id": account_id, "owner": username}

    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid token")


@app.get("/account/balance")
def check_balance(token: str):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub")

        # Find account belonging to this user
        for acc_id, acc in accounts.items():
            if acc["owner"] == username:
                return {"account_id": acc_id, "balance": acc["balance"]}

        raise HTTPException(status_code=404, detail="No account found for this user")
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid token")