"""
Quick start script - runs everything needed to get the system working
"""

import subprocess
import sys
import os

def run_command(command, description):
    """Run a command and handle errors"""
    print(f"🔄 {description}...")
    try:
        result = subprocess.run(command, shell=True, capture_output=True, text=True)
        if result.returncode == 0:
            print(f"✅ {description} completed successfully!")
            return True
        else:
            print(f"❌ {description} failed!")
            print(f"Error: {result.stderr}")
            return False
    except Exception as e:
        print(f"❌ Error running {description}: {str(e)}")
        return False

def main():
    print("🚀 Malicious Detector Quick Start")
    print("=" * 40)
    
    # Check Python
    print("🐍 Checking Python installation...")
    try:
        import sys
        version = sys.version_info
        if version.major == 3 and version.minor >= 7:
            print(f"✅ Python {version.major}.{version.minor}.{version.micro} found")
        else:
            print(f"❌ Python 3.7+ required, found {version.major}.{version.minor}")
            return
    except Exception as e:
        print(f"❌ Python check failed: {e}")
        return
    
    # Install requirements if needed
    print("📦 Checking dependencies...")
    try:
        import pandas, numpy, sklearn, tensorflow, flask
        print("✅ All major dependencies found")
    except ImportError as e:
        print(f"⚠️  Missing dependencies: {e}")
        print("📥 Installing requirements...")
        if not run_command("pip install -r requirements.txt", "Installing requirements"):
            return
    
    # Train models
    print("🎓 Training ML models...")
    if not run_command("python debug_train.py", "Training and testing models"):
        print("⚠️  Training failed, trying backup trainer...")
        if not run_command("python train_and_test.py", "Backup training"):
            print("⚠️  Backup training also failed, but continuing...")
    
    # Start the web application
    print("\n🌐 Starting web application...")
    print("=" * 40)
    print("📍 Server will start at: http://localhost:5000")
    print("🛑 Press Ctrl+C to stop the server")
    print("=" * 40)
    
    try:
        import app
    except KeyboardInterrupt:
        print("\n\n🛑 Server stopped by user")
    except Exception as e:
        print(f"\n❌ Error starting server: {e}")
        print("💡 Try running 'python app.py' manually")

if __name__ == "__main__":
    main()
