# Quick Start Guide

This guide will help you get the Cybersecurity Dashboard up and running quickly.

## Prerequisites

- Python 3.8 or higher
- XAMPP (for MySQL database)
- Git

## Step 1: Database Setup

1. **Start XAMPP**
   - Open XAMPP Control Panel
   - Start Apache and MySQL services
   - Ensure both services are running (green status)

2. **Create Database**
   - Open phpMyAdmin: `http://localhost/phpmyadmin`
   - Click on "SQL" tab
   - Copy and paste the contents of `database_schema.sql`
   - Click "Go" to execute

3. **Verify Database**
   - You should see a new database called `cybersecurity_dashboard`
   - Check that all tables are created successfully

## Step 2: Python Environment

1. **Clone Repository** (if not already done)
   ```bash
   git clone <repository-url>
   cd cybersecurity-dashboard
   ```

2. **Create Virtual Environment**
   ```bash
   python -m venv venv
   ```

3. **Activate Virtual Environment**
   ```bash
   # Windows
   venv\Scripts\activate
   
   # Linux/Mac
   source venv/bin/activate
   ```

4. **Install Dependencies**
   ```bash
   pip install -r requirements.txt
   ```

## Step 3: Configuration

1. **Create Environment File**
   Create a `.env` file in the project root:
   ```env
   DB_USER=root
   DB_PASSWORD=
   DB_HOST=localhost
   DB_PORT=3306
   DB_NAME=cybersecurity_dashboard
   SECRET_KEY=your-super-secret-key-change-this-in-production
   ```

2. **Verify Setup**
   ```bash
   python test_setup.py
   ```

## Step 4: Run Application

1. **Start the Application**
   ```bash
   python app.py
   ```

2. **Access Dashboard**
   - Open browser: `http://localhost:5000`
   - Login credentials:
     - Username: `admin`
     - Password: `admin123`

## Step 5: Verify Installation

1. **Check Dashboard**
   - All statistics should display
   - Real-time updates should work
   - Charts should be visible

2. **Test Features**
   - Navigate through different sections
   - Check real-time alerts
   - Verify system health monitoring

## Troubleshooting

### Database Issues
- Ensure MySQL is running in XAMPP
- Check database credentials in `.env`
- Verify database exists in phpMyAdmin

### Python Issues
- Activate virtual environment
- Install requirements: `pip install -r requirements.txt`
- Check Python version: `python --version`

### Application Issues
- Check console for error messages
- Verify port 5000 is not in use
- Ensure all files are in correct locations

## Next Steps

After successful installation:
1. Explore the dashboard features
2. Review the full documentation
3. Customize the system as needed
4. Set up production environment

## Support

If you encounter issues:
1. Check the troubleshooting section
2. Review error messages in console
3. Verify all prerequisites are met
4. Check the main README for detailed information
