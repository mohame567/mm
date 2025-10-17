@echo off
chcp 65001 >nul
echo ========================================
echo    تشغيل الداشبورد الأمني
echo ========================================
echo.

REM التحقق من وجود Python
python --version >nul 2>&1
if errorlevel 1 (
    echo ❌ Python غير مثبت أو غير موجود في PATH
    echo 💡 تأكد من تثبيت Python وإضافته لـ PATH
    pause
    exit /b 1
)

echo.
echo 🚀 بدء تشغيل الداشبورد...
echo 📡 المنفذ: 5000
echo 🌐 العنوان: http://localhost:5000
echo.
echo 📋 الصفحات المتاحة:
echo    / - الصفحة الرئيسية
echo    /attack-dashboard - لوحة مراقبة الهجمات
echo    /api/attack - استقبال أحداث الهجمات
echo    /api/attacks - عرض جميع الأحداث
echo.
echo ⚠️  اضغط Ctrl+C لإيقاف الخادم
echo.

python app.py

pause

