import os
from fastapi import FastAPI, HTTPException, Request, Response, Form, Cookie
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
import httpx
from pydantic import BaseModel
from typing import Optional
from jose import jwt

app = FastAPI()

app.mount("/static", StaticFiles(directory="static"), name="static")


CLIENT_ID = "61050ea2af1a7248e9f0"
CLIENT_SECRET = "cdeb05901e5b805fad8c8a164a7faff16a5ccc48"

CASDOOR_URL = "https://localhost"
REDIRECT_URI = "http://localhost:8080/static/index.html"
ORGANIZATION = "built-in"
APPLICATION_NAME = "app-built-in"

httpx_client = httpx.AsyncClient(verify=False)

class LoginRequest(BaseModel):
    code: str

@app.get("/", response_class=RedirectResponse)
async def root():
    return RedirectResponse(url="/static/index.html")

@app.post("/login")
async def login(request: Request):

    body = await request.json()
    code = body.get("code")
    
    if not code:
        raise HTTPException(status_code=400, detail="Code is missing")

    token_url = f"{CASDOOR_URL}/api/login/oauth/access_token"
    
    data = {
        "grant_type": "authorization_code",
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "code": code,
        "redirect_uri": REDIRECT_URI,
    }
    
    response = await httpx_client.post(token_url, data=data)
    
    if response.status_code != 200:
        print(f"Error from Casdoor: {response.text}")
        raise HTTPException(status_code=400, detail="Failed to obtain token from IAM platform")
        
    token_data = response.json()
    access_token = token_data.get("access_token")
    
    if not access_token:
        raise HTTPException(status_code=400, detail="No access token in response")

    return JSONResponse(content={"access_token": access_token})


jwks_cache = None

@app.get("/user-info")
async def user_info(request: Request):
    global jwks_cache

    auth_header = request.headers.get("Authorization")
    
    if not auth_header or not auth_header.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Unauthorized")
        
    token = auth_header.split(" ")[1]

    if not jwks_cache:
        try:
            oidc_config_url = f"{CASDOOR_URL}/.well-known/openid-configuration"
            oidc_response = await httpx_client.get(oidc_config_url)
            oidc_response.raise_for_status()
            jwks_uri = oidc_response.json().get("jwks_uri")
            
            jwks_response = await httpx_client.get(jwks_uri)
            jwks_response.raise_for_status()
            jwks_cache = jwks_response.json()
        except Exception as e:
            print(f"Error fetching JWKS: {e}")
            raise HTTPException(status_code=500, detail="Failed to fetch JWKS for token validation")

    try:
        casdoor_user_info = jwt.decode(
            token,
            jwks_cache,
            algorithms=["RS256"],
            options={"verify_aud": False}
        )
    except jwt.JWTError as e:
        print(f"JWT Validation Error: {e}")
        raise HTTPException(status_code=401, detail="Unauthorized - Invalid Token Signature")

    mapped_info = {
        "userid": casdoor_user_info.get("sub"),
        "username": casdoor_user_info.get("preferred_username") or casdoor_user_info.get("name") or "Unknown"
    }
    
    mapped_info["original_casdoor_info"] = casdoor_user_info
    
    return mapped_info
