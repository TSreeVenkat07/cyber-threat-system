"""
Secure Cyber Threat Operations Backend Server
Replaces local filesystem access with authenticated REST API & Real-Time SSE streaming.
"""
import os
import json
import asyncio
import random
import uvicorn
from contextlib import asynccontextmanager
from datetime import datetime
from fastapi import FastAPI, Response, Request, HTTPException, Depends, status
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse, FileResponse, StreamingResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List, Optional

# Absolute Imports for the workspace components
from predict import CyberThreatPredictor
from risk_engine import MissionAwareRiskEngine
from demo import CyberAttackSimulator

# Resolve root directory paths dynamically to enable robust location independence
BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))
FRONTEND_DIR = os.path.abspath(os.path.join(os.path.dirname(BACKEND_DIR), 'frontend'))

# Global Memory State (Replaces threats.json text files)
threats_list = []
subscribers = []  # List of asyncio.Queue for real-time clients

# Active simulation agent that runs inside the server thread (async)
async def auto_simulation_engine():
    print("[ENGINE] Starting real-time cyber attack assessment loop...")
    try:
        simulator = CyberAttackSimulator()
    except Exception as e:
        print(f"[ENGINE ERROR] Failed to initialize CyberAttackSimulator: {e}")
        return
    
    while True:
        # Generate simulated logs at random safe intervals (5-8 seconds)
        await asyncio.sleep(random.randint(5, 8))
        
        try:
            # Select scenario
            scenario = random.choice(simulator.attack_scenarios)
            
            # Execute prediction & risk scoring
            prediction = simulator.predictor.predict(scenario['data'])
            assessment = simulator.risk_engine.assess_threat(
                prediction,
                scenario['asset'],
                scenario['mission_phase']
            )
            
            threat_id = len(threats_list) + 1
            
            threat_data = {
                'threat_id': str(threat_id),
                'attack_type': assessment['attack_type'],
                'source_ip': scenario['data']['source_ip'],
                'target_asset': assessment['asset'],
                'confidence': round(assessment['ai_confidence'] * 100, 0),
                'risk_score': round(assessment['risk_score'], 1),
                'threat_level': assessment['threat_level'],
                'asset_criticality': assessment['asset_criticality'],
                'mission_phase': assessment['mission_phase'],
                'timestamp': datetime.now().strftime('%H:%M:%S UTC'),
                'actions': assessment['recommended_actions'],
                'attack_severity': assessment['attack_severity'],
                'mission_urgency': assessment['mission_urgency'],
                'automation_level': assessment['automation_level'],
                'human_approval_required': assessment['human_approval_required']
            }
            
            # Store to central server memory state
            threats_list.append(threat_data)
            
            # Print safe ASCII log to stdout to prevent CP1252 Windows crash
            print(f"[ALERT] {threat_data['attack_type']} -> {threat_data['target_asset']} | Risk: {threat_data['risk_score']}")
            
            # Push new threat to all active browsers asynchronously
            for queue in subscribers:
                await queue.put({
                    'type': 'threat',
                    'data': threat_data,
                    'total_count': len(threats_list)
                })
        except Exception as e:
            print(f"[ENGINE ERROR] Simulation loop error: {e}")

# Modern lifespan context manager for FastAPI background tasks
@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup tasks
    sim_task = asyncio.create_task(auto_simulation_engine())
    yield
    # Shutdown tasks
    sim_task.cancel()
    try:
        await sim_task
    except asyncio.CancelledError:
        pass

app = FastAPI(
    title="Mission-Aware Cyber Threat API", 
    description="Secure defense-grade API for real-time threat assessment.",
    lifespan=lifespan
)

# Enable CORS in case operators need access from specific subnet addresses
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Identity Context: Demo credentials moved to Server Layer
VALID_CREDENTIALS = {
    'admin': 'CyberSecure2024!',
    'analyst': 'ThreatWatch@123',
    'security': 'DefenseAI#2024'
}

# A secure mock signature for simulated JWT tokens
SECRET_JWT_PREFIX = "DEF_JWT_SIG_VERIFIED_"

class LoginRequest(BaseModel):
    username: str
    password: str

@app.post("/api/auth/login")
async def login(req: LoginRequest):
    """Secure, server-side authentication validation"""
    print(f"[AUTH] Login attempt for user: {req.username}")
    if req.username in VALID_CREDENTIALS and VALID_CREDENTIALS[req.username] == req.password:
        token = f"{SECRET_JWT_PREFIX}{req.username}"
        print(f"[AUTH] Login SUCCESS for user: {req.username}")
        return {
            "access_token": token, 
            "token_type": "bearer", 
            "username": req.username
        }
    print(f"[AUTH] Login FAILED for user: {req.username}")
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED, 
        detail="Invalid security credentials provided."
    )

# Dependency for securing standard REST endpoints
def get_current_user(request: Request):
    auth_header = request.headers.get("Authorization")
    if not auth_header or not auth_header.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, 
            detail="Missing or invalid authorization header."
        )
    
    token = auth_header.split(" ")[1]
    if not token.startswith(SECRET_JWT_PREFIX):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, 
            detail="Tampered or invalid session token."
        )
    
    # Extract user identity from valid token
    return token.replace(SECRET_JWT_PREFIX, "")

@app.get("/api/threats")
async def get_threats(user: str = Depends(get_current_user)):
    """Secure access to full threat history"""
    return {"threats": threats_list, "count": len(threats_list)}

@app.get("/api/stream")
async def stream_events(request: Request):
    """
    Server-Sent Events (SSE) push endpoint.
    Replaces 2-second browser filesystem polling with sub-millisecond push events.
    """
    # Auth Gate for EventSource (Token passed via query string since EventSource lacks native headers)
    token = request.query_params.get("token")
    if not token or not token.startswith(SECRET_JWT_PREFIX):
        raise HTTPException(status_code=401, detail="Unauthorized stream connection attempt.")

    async def event_generator():
        queue = asyncio.Queue()
        subscribers.append(queue)
        try:
            # Push initial connection event and existing backlog immediately
            yield f"data: {json.dumps({'type': 'connected', 'history': threats_list})}\n\n"
            
            while True:
                # Disconnect logic to prevent server memory leaks
                if await request.is_disconnected():
                    break
                
                # Await incoming threats from simulation task
                event = await queue.get()
                yield f"data: {json.dumps(event)}\n\n"
        finally:
            subscribers.remove(queue)

    return StreamingResponse(event_generator(), media_type="text/event-stream")

# Secure Routing to prevent local file:// execution bypass
@app.get("/")
async def root():
    return FileResponse(os.path.join(FRONTEND_DIR, "login.html"))

@app.get("/login.html")
async def login_page():
    return FileResponse(os.path.join(FRONTEND_DIR, "login.html"))

@app.get("/dashboard.html")
async def dashboard_page():
    return FileResponse(os.path.join(FRONTEND_DIR, "dashboard.html"))

# Serve static frontend assets securely from the sibling directory
app.mount("/", StaticFiles(directory=FRONTEND_DIR), name="static")

if __name__ == "__main__":
    print("\n" + "="*70)
    print("SECURE MISSION-AWARE OPERATIONS PLATFORM")
    print("="*70)
    print("Deploying Web Server: http://127.0.0.1:8000")
    print("Press CTRL+C to terminate service.")
    print("="*70 + "\n")
    
    # Run using Uvicorn
    uvicorn.run("server:app", host="127.0.0.1", port=8000, log_level="info", reload=False)
