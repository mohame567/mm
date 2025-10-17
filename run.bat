@echo off
echo ========================================
echo    داش بورد الأمن السيبراني
echo ========================================
echo.

echo جاري التحقق من Python...
python --version >nul 2>&1
if errorlevel 1 (
    echo خطأ: Python غير مثبت أو غير موجود في PATH
    echo يرجى تثبيت Python 3.8+ من https://python.org
    pause
    exit /b 1
)

echo جاري التحقق من البيئة الافتراضية...
if not exist "venv" (
    echo إنشاء بيئة افتراضية جديدة...
    python -m venv venv
)

echo تفعيل البيئة الافتراضية...
call venv\Scripts\activate

echo تثبيت المتطلبات...
pip install -r requirements.txt

echo.
echo ========================================
echo    تشغيل التطبيق...
echo ========================================
echo.
echo التطبيق سيعمل على: http://localhost:5000
echo بيانات الدخول: admin / admin123
echo.
echo اضغط Ctrl+C لإيقاف التطبيق
echo.

python app.py

pause
