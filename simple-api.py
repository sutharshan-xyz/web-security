from fastapi import FastAPI
from fastapi.responses import JSONResponse
from pydantic import BaseModel
import uvicorn

app = FastAPI()

API_KEY = "123ABCKEY"

@app.middleware("http")
async def check_api_key(request, call_next):
    key = request.headers.get("X-API-KEY")
    if key != API_KEY:
        return JSONResponse(status_code=401, content={"error":"unauthorized"})
    return await call_next(request)

@app.get("/welcome")
def welcome():
    return {"message":"Welcome to my FastAPI app!"}

@app.get("/user")
def user_profile():
    return {
        "name":"Sutharshan",
        "whoami":"Application Security Engineer",
        "website":"https://sutharshan.tech"
    }

@app.get("/user/{user_id}")
def user_profile(user_id:int):
    if (user_id == 0):
        return {
        "name":"Sutharshan",
        "whoami":"Application Security Engineer",
        "website":"https://sutharshan.tech"
    }
    else:
        return {
        "name":"Guest",
        "whoami":"Intruder",
        "website":"************"
    }

class User(BaseModel):
    name:str
    age:int
    email:str

users = []

@app.post("/user")
def create_user(user:User):
    users.append(user.dict())
    return {"message":"user added successfully", "total_users":len(users)}

@app.get("/users/{user_id}")
def get_user(user_id: int):
    return users[user_id]

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8000)
