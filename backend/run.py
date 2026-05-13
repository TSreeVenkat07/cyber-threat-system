"""
Secure Threat Dashboard - Main Root Launcher
Bootstraps the unified FastAPI API and simulation environment with UTF-8 support.
"""
import subprocess
import sys
import os

def launch_server():
    print("="*70)
    print("[ROOT LAUNCHER] SECURE CYBER DEFENSE OPS PLATFORM")
    print("="*70)
    print("Initializing system and loading predictive ML models...")
    
    # Configure absolute directory context
    current_dir = os.path.dirname(os.path.abspath(__file__))
    
    # 1. Critical Fix: Force UTF-8 coding system globally in environment
    # This permanently secures Windows console stdout from CP1252 emoji encoding crashes
    os.environ["PYTHONUTF8"] = "1"
    
    # 2. Relocate process working context to this module's directory
    os.chdir(current_dir)
    print(f"Environment: Execution anchored at: {current_dir}")
    print("Platform Target Address: http://127.0.0.1:8000")
    print("="*70 + "\n")
    
    # 3. Launch Server Module
    try:
        subprocess.run([sys.executable, "-X", "utf8", "server.py"], check=True)
    except KeyboardInterrupt:
        print("\nOperations platform terminated gracefully by operator.")
    except subprocess.CalledProcessError as e:
        print(f"\nRuntime Alert: Server exited with code {e.returncode}")

if __name__ == "__main__":
    launch_server()
