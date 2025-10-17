-- =====================================================
-- Cybersecurity Dashboard Database Schema
-- =====================================================

-- Create database
CREATE DATABASE IF NOT EXISTS cybersecurity_dashboard
CHARACTER SET utf8mb4
COLLATE utf8mb4_unicode_ci;

USE cybersecurity_dashboard;

-- =====================================================
-- Tables
-- =====================================================

-- Users table for authentication
CREATE TABLE users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    full_name VARCHAR(255) NOT NULL,
    username VARCHAR(100) UNIQUE NOT NULL,
    email VARCHAR(255) UNIQUE NOT NULL,
    hashed_password VARCHAR(255) NOT NULL,
    is_active BOOLEAN DEFAULT TRUE,
    is_superuser BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_username (username),
    INDEX idx_email (email),
    INDEX idx_created_at (created_at)
);

-- Devices table for connected systems
CREATE TABLE devices (
    id INT AUTO_INCREMENT PRIMARY KEY,
    device_name VARCHAR(255) NOT NULL,
    device_type VARCHAR(100) NOT NULL,
    system_name VARCHAR(100) NOT NULL,
    ip_address VARCHAR(45) NOT NULL,
    status VARCHAR(50) DEFAULT 'online',
    last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_system_name (system_name),
    INDEX idx_status (status),
    INDEX idx_last_seen (last_seen)
);

-- Logs table for system events
CREATE TABLE logs (
    id INT AUTO_INCREMENT PRIMARY KEY,
    system_name VARCHAR(100) NOT NULL,
    log_level VARCHAR(20) NOT NULL,
    message TEXT NOT NULL,
    source VARCHAR(255),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_system_name (system_name),
    INDEX idx_log_level (log_level),
    INDEX idx_created_at (created_at)
);

-- Alerts table for security alerts
CREATE TABLE alerts (
    id INT AUTO_INCREMENT PRIMARY KEY,
    system_name VARCHAR(100) NOT NULL,
    alert_type VARCHAR(100) NOT NULL,
    severity VARCHAR(20) NOT NULL,
    title VARCHAR(255) NOT NULL,
    description TEXT,
    source_ip VARCHAR(45),
    is_resolved BOOLEAN DEFAULT FALSE,
    resolved_at TIMESTAMP NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_system_name (system_name),
    INDEX idx_severity (severity),
    INDEX idx_is_resolved (is_resolved),
    INDEX idx_created_at (created_at)
);

-- Predictions table for AI model results
CREATE TABLE predictions (
    id INT AUTO_INCREMENT PRIMARY KEY,
    system_name VARCHAR(100) NOT NULL,
    prediction_type VARCHAR(100) NOT NULL,
    confidence FLOAT NOT NULL,
    result VARCHAR(255) NOT NULL,
    input_data TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_system_name (system_name),
    INDEX idx_prediction_type (prediction_type),
    INDEX idx_created_at (created_at)
);

-- System health monitoring table
CREATE TABLE system_health (
    id INT AUTO_INCREMENT PRIMARY KEY,
    system_name VARCHAR(100) NOT NULL,
    status VARCHAR(50) NOT NULL,
    cpu_usage FLOAT,
    memory_usage FLOAT,
    disk_usage FLOAT,
    network_latency FLOAT,
    response_time FLOAT,
    uptime_seconds INT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_system_name (system_name),
    INDEX idx_status (status),
    INDEX idx_created_at (created_at)
);

-- =====================================================
-- Sample Data
-- =====================================================

-- Insert sample users
INSERT INTO users (full_name, username, email, hashed_password, is_superuser) VALUES
('System Administrator', 'admin', 'admin@cybersecurity.com', '$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewdBPj/RK.s5u.Gi', TRUE),
('Security Analyst', 'analyst', 'analyst@cybersecurity.com', '$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewdBPj/RK.s5u.Gi', FALSE),
('Network Engineer', 'engineer', 'engineer@cybersecurity.com', '$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewdBPj/RK.s5u.Gi', FALSE);

-- Insert sample devices
INSERT INTO devices (device_name, device_type, system_name, ip_address, status) VALUES
('Bank Server 1', 'server', 'bank', '192.168.1.10', 'online'),
('Bank Server 2', 'server', 'bank', '192.168.1.11', 'online'),
('Bank Database', 'database', 'bank', '192.168.1.12', 'online'),
('Hospital Web Server', 'server', 'hospital', '192.168.2.10', 'online'),
('Hospital Database', 'database', 'hospital', '192.168.2.11', 'online'),
('Hospital Backup Server', 'server', 'hospital', '192.168.2.12', 'offline'),
('Airport Security System', 'security', 'airport', '192.168.3.10', 'online'),
('Airport Network Switch', 'network', 'airport', '192.168.3.11', 'online'),
('Airport Firewall', 'security', 'airport', '192.168.3.12', 'warning');

-- Insert sample logs
INSERT INTO logs (system_name, log_level, message, source) VALUES
('bank', 'INFO', 'User authentication successful', 'auth_service'),
('bank', 'INFO', 'Database backup completed successfully', 'backup_service'),
('bank', 'WARNING', 'High memory usage detected on server 1', 'monitoring_service'),
('bank', 'ERROR', 'Failed to connect to external payment gateway', 'payment_service'),
('bank', 'CRITICAL', 'Multiple failed login attempts detected', 'security_service'),
('hospital', 'INFO', 'Patient data synchronization completed', 'sync_service'),
('hospital', 'INFO', 'Medical device calibration successful', 'device_service'),
('hospital', 'WARNING', 'Database connection pool running low', 'db_service'),
('hospital', 'ERROR', 'Failed to send emergency notification', 'notification_service'),
('hospital', 'CRITICAL', 'Unauthorized access attempt to patient records', 'security_service'),
('airport', 'INFO', 'Security scan completed successfully', 'security_service'),
('airport', 'INFO', 'Passenger screening system operational', 'screening_service'),
('airport', 'WARNING', 'Network latency increased', 'network_service'),
('airport', 'ERROR', 'Camera system malfunction detected', 'surveillance_service'),
('airport', 'CRITICAL', 'Firewall rule violation detected', 'firewall_service');

-- Insert sample alerts
INSERT INTO alerts (system_name, alert_type, severity, title, description, source_ip) VALUES
('bank', 'security_breach', 'critical', 'Unauthorized access attempt', 'Multiple failed login attempts detected from suspicious IP', '192.168.1.100'),
('bank', 'system_failure', 'high', 'Database connection timeout', 'Database server not responding to connection requests', '192.168.1.12'),
('bank', 'performance_issue', 'medium', 'High CPU usage detected', 'CPU usage exceeded 90% on server 1', '192.168.1.10'),
('hospital', 'security_breach', 'critical', 'Patient data access violation', 'Unauthorized access attempt to sensitive patient records', '192.168.2.50'),
('hospital', 'system_failure', 'high', 'Backup server offline', 'Backup server has been offline for more than 2 hours', '192.168.2.12'),
('hospital', 'performance_issue', 'medium', 'High memory usage', 'Memory usage exceeded 85% on web server', '192.168.2.10'),
('airport', 'security_breach', 'critical', 'Perimeter security breach', 'Unauthorized access detected at security checkpoint', '192.168.3.100'),
('airport', 'system_failure', 'high', 'Camera system failure', 'Multiple surveillance cameras offline', '192.168.3.15'),
('airport', 'performance_issue', 'medium', 'Network congestion', 'Network latency increased by 200%', '192.168.3.11');

-- Insert sample predictions
INSERT INTO predictions (system_name, prediction_type, confidence, result, input_data) VALUES
('bank', 'threat_detection', 0.95, 'high_risk', '{"source_ip": "192.168.1.100", "activity_pattern": "suspicious"}'),
('bank', 'anomaly_detection', 0.87, 'anomaly_detected', '{"cpu_usage": 95, "memory_usage": 88, "network_traffic": "unusual"}'),
('hospital', 'threat_detection', 0.92, 'medium_risk', '{"access_pattern": "unusual", "time_of_day": "off_hours"}'),
('hospital', 'anomaly_detection', 0.78, 'normal', '{"system_metrics": "within_normal_range"}'),
('airport', 'threat_detection', 0.98, 'critical_risk', '{"security_event": "perimeter_breach", "location": "checkpoint_3"}'),
('airport', 'anomaly_detection', 0.85, 'anomaly_detected', '{"network_traffic": "spike", "source": "unknown_device"}');

-- Insert sample system health data
INSERT INTO system_health (system_name, status, cpu_usage, memory_usage, disk_usage, network_latency, response_time, uptime_seconds) VALUES
('bank', 'healthy', 45.2, 67.8, 34.5, 12.3, 45.6, 86400),
('bank', 'healthy', 52.1, 71.2, 38.9, 15.7, 52.3, 86400),
('hospital', 'warning', 78.9, 85.4, 67.2, 45.6, 123.4, 72000),
('hospital', 'healthy', 34.7, 58.9, 42.1, 18.9, 67.8, 86400),
('airport', 'critical', 92.3, 94.7, 89.1, 156.7, 345.2, 36000),
('airport', 'warning', 68.5, 82.3, 73.4, 67.8, 234.5, 64800);

-- =====================================================
-- Views
-- =====================================================

-- Alert statistics view
CREATE VIEW alert_statistics AS
SELECT 
    system_name,
    COUNT(*) as total_alerts,
    COUNT(CASE WHEN severity = 'critical' THEN 1 END) as critical_alerts,
    COUNT(CASE WHEN severity = 'high' THEN 1 END) as high_alerts,
    COUNT(CASE WHEN severity = 'medium' THEN 1 END) as medium_alerts,
    COUNT(CASE WHEN severity = 'low' THEN 1 END) as low_alerts,
    COUNT(CASE WHEN is_resolved = FALSE THEN 1 END) as unresolved_alerts,
    COUNT(CASE WHEN is_resolved = TRUE THEN 1 END) as resolved_alerts
FROM alerts
GROUP BY system_name;

-- Log statistics view
CREATE VIEW log_statistics AS
SELECT 
    system_name,
    COUNT(*) as total_logs,
    COUNT(CASE WHEN log_level = 'CRITICAL' THEN 1 END) as critical_logs,
    COUNT(CASE WHEN log_level = 'ERROR' THEN 1 END) as error_logs,
    COUNT(CASE WHEN log_level = 'WARNING' THEN 1 END) as warning_logs,
    COUNT(CASE WHEN log_level = 'INFO' THEN 1 END) as info_logs,
    COUNT(CASE WHEN created_at >= DATE_SUB(NOW(), INTERVAL 24 HOUR) THEN 1 END) as logs_24h
FROM logs
GROUP BY system_name;

-- Device status summary view
CREATE VIEW device_status_summary AS
SELECT 
    system_name,
    COUNT(*) as total_devices,
    COUNT(CASE WHEN status = 'online' THEN 1 END) as online_devices,
    COUNT(CASE WHEN status = 'offline' THEN 1 END) as offline_devices,
    COUNT(CASE WHEN status = 'warning' THEN 1 END) as warning_devices,
    ROUND((COUNT(CASE WHEN status = 'online' THEN 1 END) / COUNT(*)) * 100, 2) as uptime_percentage
FROM devices
GROUP BY system_name;

-- =====================================================
-- Triggers
-- =====================================================

-- Update alert resolved timestamp
DELIMITER //
CREATE TRIGGER update_alert_resolved_at
BEFORE UPDATE ON alerts
FOR EACH ROW
BEGIN
    IF NEW.is_resolved = TRUE AND OLD.is_resolved = FALSE THEN
        SET NEW.resolved_at = CURRENT_TIMESTAMP;
    END IF;
END//
DELIMITER ;

-- Update device last seen timestamp
DELIMITER //
CREATE TRIGGER update_device_last_seen
BEFORE UPDATE ON devices
FOR EACH ROW
BEGIN
    IF NEW.status != OLD.status THEN
        SET NEW.last_seen = CURRENT_TIMESTAMP;
    END IF;
END//
DELIMITER ;

-- =====================================================
-- Stored Procedures
-- =====================================================

-- Cleanup old logs (keep last 30 days)
DELIMITER //
CREATE PROCEDURE cleanup_old_logs()
BEGIN
    DELETE FROM logs 
    WHERE created_at < DATE_SUB(NOW(), INTERVAL 30 DAY);
    
    SELECT ROW_COUNT() as deleted_logs;
END//
DELIMITER ;

-- Get system statistics
DELIMITER //
CREATE PROCEDURE get_system_statistics()
BEGIN
    SELECT 
        'alerts' as metric_type,
        system_name,
        COUNT(*) as count,
        MAX(created_at) as last_updated
    FROM alerts 
    WHERE created_at >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
    GROUP BY system_name
    
    UNION ALL
    
    SELECT 
        'logs' as metric_type,
        system_name,
        COUNT(*) as count,
        MAX(created_at) as last_updated
    FROM logs 
    WHERE created_at >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
    GROUP BY system_name
    
    UNION ALL
    
    SELECT 
        'devices' as metric_type,
        system_name,
        COUNT(*) as count,
        MAX(last_seen) as last_updated
    FROM devices
    GROUP BY system_name;
END//
DELIMITER ;

-- =====================================================
-- Indexes for Performance
-- =====================================================

-- Composite indexes for common queries
CREATE INDEX idx_alerts_system_severity ON alerts(system_name, severity);
CREATE INDEX idx_alerts_created_resolved ON alerts(created_at, is_resolved);
CREATE INDEX idx_logs_system_level_time ON logs(system_name, log_level, created_at);
CREATE INDEX idx_devices_system_status ON devices(system_name, status);
CREATE INDEX idx_health_system_time ON system_health(system_name, created_at);

-- =====================================================
-- Permissions (if using separate database user)
-- =====================================================

-- Uncomment and modify if using a separate database user
-- GRANT SELECT, INSERT, UPDATE, DELETE ON cybersecurity_dashboard.* TO 'dashboard_user'@'localhost';
-- FLUSH PRIVILEGES;

-- =====================================================
-- Database Schema Complete
-- =====================================================
