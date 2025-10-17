#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Database Setup Script for Cybersecurity Dashboard
This script creates the database and tables based on database_schema.sql
"""

import pymysql
import os
from config import Config

def create_database():
    """Create database and tables"""
    try:
        # Connect to MySQL server (without specifying database)
        connection = pymysql.connect(
            host='localhost',
            user='root',
            password='',
            charset='utf8mb4'
        )
        
        cursor = connection.cursor()
        
        print("🔗 تم الاتصال بخادم MySQL بنجاح")
        
        # Create database if not exists
        cursor.execute("CREATE DATABASE IF NOT EXISTS cybersecurity_dashboard CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci")
        print("✅ تم إنشاء قاعدة البيانات 'cybersecurity_dashboard'")
        
        # Use the database
        cursor.execute("USE cybersecurity_dashboard")
        
        # Read and execute SQL schema
        with open('database_schema.sql', 'r', encoding='utf-8') as file:
            sql_content = file.read()
        
        # Split SQL statements and execute them
        statements = sql_content.split(';')
        
        for statement in statements:
            statement = statement.strip()
            if statement and not statement.startswith('--') and not statement.startswith('/*'):
                try:
                    cursor.execute(statement)
                    print(f"✅ تم تنفيذ: {statement[:50]}...")
                except Exception as e:
                    if "already exists" not in str(e).lower():
                        print(f"⚠️ تحذير: {e}")
        
        connection.commit()
        print("🎉 تم إنشاء قاعدة البيانات وجداولها بنجاح!")
        
        # Show created tables
        cursor.execute("SHOW TABLES")
        tables = cursor.fetchall()
        print(f"\n📋 الجداول المُنشأة:")
        for table in tables:
            print(f"  - {table[0]}")
        
        # Show sample data count
        cursor.execute("SELECT COUNT(*) FROM users")
        user_count = cursor.fetchone()[0]
        print(f"\n👥 عدد المستخدمين: {user_count}")
        
        cursor.execute("SELECT COUNT(*) FROM devices")
        device_count = cursor.fetchone()[0]
        print(f"🖥️ عدد الأجهزة: {device_count}")
        
        cursor.execute("SELECT COUNT(*) FROM alerts")
        alert_count = cursor.fetchone()[0]
        print(f"🚨 عدد التنبيهات: {alert_count}")
        
        cursor.execute("SELECT COUNT(*) FROM logs")
        log_count = cursor.fetchone()[0]
        print(f"📝 عدد السجلات: {log_count}")
        
    except Exception as e:
        print(f"❌ خطأ في إنشاء قاعدة البيانات: {e}")
        print("\n💡 تأكد من:")
        print("  1. تشغيل XAMPP وخدمة MySQL")
        print("  2. وجود كلمة مرور لقاعدة البيانات (إذا كانت موجودة)")
        print("  3. صلاحيات المستخدم 'root'")
        
    finally:
        if 'connection' in locals():
            connection.close()
            print("\n🔌 تم إغلاق الاتصال بقاعدة البيانات")

if __name__ == '__main__':
    print("🚀 بدء إعداد قاعدة البيانات...")
    print("=" * 50)
    create_database()
    print("=" * 50)
    print("✨ انتهى إعداد قاعدة البيانات!")
