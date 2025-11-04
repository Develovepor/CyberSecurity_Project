@echo off
echo 🛡️  Malicious URL/Email Detector Setup Script
echo ==============================================

REM Check if Python is installed
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo ❌ Python is not installed. Please install Python 3.7+ and try again.
    pause
    exit /b 1
)

echo ✅ Python found

REM Create virtual environment
echo 📦 Creating virtual environment...
python -m venv venv

REM Activate virtual environment
echo 🔄 Activating virtual environment...
call venv\Scripts\activate.bat

REM Upgrade pip
echo ⬆️  Upgrading pip...
python -m pip install --upgrade pip

REM Install requirements
echo 📚 Installing requirements...
pip install -r requirements.txt

echo.
echo 🎉 Setup complete!
echo.
echo To run the application:
echo 1. Activate the virtual environment:
echo    venv\Scripts\activate.bat
echo 2. Run the application:
echo    python app.py
echo.
echo Then open your browser to: http://localhost:5000
pause
