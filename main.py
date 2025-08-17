import os
import asyncio
import logging
import secrets
from typing import Dict, List, Optional
from datetime import datetime, timedelta
from fastapi import FastAPI, HTTPException, Depends, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.middleware.cors import CORSMiddleware
import jwt
from pydantic import BaseModel
import uvicorn

# Import FastMCP components
try:
    from fastmcp import FastMCP
    from mcp.types import Tool, TextContent, Resource
except ImportError:
    print("FastMCP not installed. Install with: pip install fastmcp")
    exit(1)

# Configuration
def generate_secret_key():
    """Generate a cryptographically secure secret key."""
    return secrets.token_urlsafe(32)

# Get SECRET_KEY from environment or generate a secure one
SECRET_KEY = os.getenv("SECRET_KEY")
if not SECRET_KEY:
    SECRET_KEY = generate_secret_key()
    print(f"⚠️  WARNING: Using auto-generated SECRET_KEY. For production, set environment variable:")
    print(f"   export SECRET_KEY='{SECRET_KEY}'")
    print(f"   Or for Railway: railway variables set SECRET_KEY='{SECRET_KEY}'")

ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

# Setup logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Authentication models
class TokenData(BaseModel):
    username: Optional[str] = None

class User(BaseModel):
    username: str
    full_name: Optional[str] = None

class UserLogin(BaseModel):
    username: str
    password: str

# Simple user database (in production, use a real database)
fake_users_db = {
    "demo": {
        "username": "demo",
        "full_name": "Demo User",
        "hashed_password": "demo123",  # In production, use proper hashing
    }
}

# JWT token functions
def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=15)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

def verify_token(credentials: HTTPAuthorizationCredentials = Depends(HTTPBearer())):
    try:
        payload = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Could not validate credentials"
            )
        token_data = TokenData(username=username)
    except jwt.PyJWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials"
        )
    
    user = fake_users_db.get(token_data.username)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials"
        )
    return User(**user)

# Initialize FastAPI app
app = FastAPI(title="MCP Server with Authentication", version="1.0.0")

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # In production, specify actual origins
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize FastMCP
mcp_server = FastMCP("Basic MCP Server")

# Authentication endpoint
@app.post("/login")
async def login(user_credentials: UserLogin):
    user = fake_users_db.get(user_credentials.username)
    if not user or user["hashed_password"] != user_credentials.password:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password"
        )
    
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": user["username"]}, expires_delta=access_token_expires
    )
    return {"access_token": access_token, "token_type": "bearer"}

# Health check endpoint
@app.get("/health")
async def health_check():
    return {"status": "healthy", "timestamp": datetime.utcnow().isoformat()}

# Protected MCP endpoints
@app.get("/protected")
async def protected_route(current_user: User = Depends(verify_token)):
    return {"message": f"Hello {current_user.full_name}, you have access to the MCP server!"}

# MCP Tools with authentication
@mcp_server.tool()
async def get_current_time(current_user: User = Depends(verify_token)) -> str:
    """Get the current time."""
    return f"Current time: {datetime.now().isoformat()}"

@mcp_server.tool()
async def echo_message(message: str, current_user: User = Depends(verify_token)) -> str:
    """Echo a message back."""
    return f"Echo from {current_user.username}: {message}"

@mcp_server.tool()
async def calculate_sum(a: float, b: float, current_user: User = Depends(verify_token)) -> str:
    """Calculate the sum of two numbers."""
    result = a + b
    return f"The sum of {a} and {b} is {result}"

@mcp_server.tool()
async def get_user_info(current_user: User = Depends(verify_token)) -> str:
    """Get information about the current user."""
    return f"User: {current_user.username} ({current_user.full_name})"

# MCP Resources
@mcp_server.resource("user://profile/{username}")
async def get_user_profile(username: str, current_user: User = Depends(verify_token)) -> str:
    """Get user profile information."""
    # Ensure user can only access their own profile
    if username != current_user.username:
        raise HTTPException(status_code=403, detail="Access denied")
    return f"Profile for {current_user.username}: {current_user.full_name}"

# Run the server
if __name__ == "__main__":
    # Get port from environment variable or default to 8000
    port = int(os.getenv("PORT", 8000))
    
    print(f"Starting MCP Server on port {port}")
    print(f"SECRET_KEY configured: {'✅ From environment' if os.getenv('SECRET_KEY') else '⚠️  Auto-generated (not persistent)'}")
    print("Available endpoints:")
    print(f"  - Health check: http://localhost:{port}/health")
    print(f"  - Login: http://localhost:{port}/login")
    print(f"  - Protected route: http://localhost:{port}/protected")
    print("\nTest credentials:")
    print("  Username: demo")
    print("  Password: demo123")
    
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=port,
        reload=False
    )