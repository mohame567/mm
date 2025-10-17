from flask import Flask, render_template, request, jsonify, flash, redirect, url_for
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from flask_socketio import SocketIO, emit
from werkzeug.security import generate_password_hash
from datetime import datetime, timedelta
import random
import time
import threading
import hashlib
import os
from config import Config
from sqlalchemy import or_, func
from unified_ai_classifier import unified_classifier

def check_password_hash_custom(hashed_password, password):
    """التحقق من كلمة المرور باستخدام SHA256"""
    try:
        method, salt, hash_value = hashed_password.split('$')
        if method == 'sha256':
            hash_obj = hashlib.sha256()
            hash_obj.update((password + salt).encode('utf-8'))
            return hash_obj.hexdigest() == hash_value
    except:
        pass
    return False

# Initialize Flask app
app = Flask(__name__)
app.config.from_object(Config)

# Initialize extensions
db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading')

# Database Models
class User(UserMixin, db.Model):
    """User model for authentication"""
    __tablename__ = 'users'
    
    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(255), nullable=False)
    username = db.Column(db.String(100), unique=True, nullable=False)
    email = db.Column(db.String(255), unique=True, nullable=False)
    hashed_password = db.Column(db.String(255), nullable=False)
    is_active = db.Column(db.Boolean, default=True)
    is_superuser = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

class Device(db.Model):
    """Device model for connected systems"""
    __tablename__ = 'devices'
    
    id = db.Column(db.Integer, primary_key=True)
    device_name = db.Column(db.String(255), nullable=False)
    device_type = db.Column(db.String(100), nullable=False)
    system_name = db.Column(db.String(100), nullable=False)
    ip_address = db.Column(db.String(45), nullable=False)
    status = db.Column(db.String(50), default='online')
    last_seen = db.Column(db.DateTime, default=datetime.utcnow)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

class Log(db.Model):
    """Log model for system events"""
    __tablename__ = 'logs'
    
    id = db.Column(db.Integer, primary_key=True)
    system_name = db.Column(db.String(100), nullable=False)
    log_level = db.Column(db.String(20), nullable=False)
    message = db.Column(db.Text, nullable=False)
    source = db.Column(db.String(255))
    source_ip = db.Column(db.String(45))
    destination_ip = db.Column(db.String(45))
    protocol = db.Column(db.String(20))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class Alert(db.Model):
    """Alert model for security alerts"""
    __tablename__ = 'alerts'
    
    id = db.Column(db.Integer, primary_key=True)
    system_name = db.Column(db.String(100), nullable=False)
    alert_type = db.Column(db.String(100), nullable=False)
    severity = db.Column(db.String(20), nullable=False)
    title = db.Column(db.String(255), nullable=False)
    description = db.Column(db.Text)
    source_ip = db.Column(db.String(45))
    is_resolved = db.Column(db.Boolean, default=False)
    resolved_at = db.Column(db.DateTime)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

class Prediction(db.Model):
    """Prediction model for AI model results"""
    __tablename__ = 'predictions'
    
    id = db.Column(db.Integer, primary_key=True)
    system_name = db.Column(db.String(100), nullable=False)
    prediction_type = db.Column(db.String(100), nullable=False)
    confidence = db.Column(db.Float, nullable=False)
    result = db.Column(db.String(255), nullable=False)
    input_data = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class SystemHealth(db.Model):
    """System health monitoring model"""
    __tablename__ = 'system_health'
    
    id = db.Column(db.Integer, primary_key=True)
    system_name = db.Column(db.String(100), nullable=False)
    status = db.Column(db.String(50), nullable=False)
    cpu_usage = db.Column(db.Float)
    memory_usage = db.Column(db.Float)
    disk_usage = db.Column(db.Float)
    network_latency = db.Column(db.Float)
    response_time = db.Column(db.Float)
    uptime_seconds = db.Column(db.Integer)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

# User loader for Flask-Login
@login_manager.user_loader
def load_user(user_id):
    """Load user by ID for Flask-Login"""
    return User.query.get(int(user_id))

# Routes

@app.route('/')
def home():
    """Public home page with link to login"""
    return render_template('home.html')

@app.route('/dashboard')
@login_required
def dashboard():
    """Main dashboard page"""
    return render_template('dashboard.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    """User login page"""
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    
    if request.method == 'POST':
        username_or_email = request.form.get('username')
        password = request.form.get('password')
        
        # Try to find user by username or email
        user = User.query.filter(
            (User.username == username_or_email) | (User.email == username_or_email)
        ).first()
        
        if user and check_password_hash_custom(user.hashed_password, password):
            login_user(user)
            flash('Login successful!', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid username or password', 'error')
    
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    """User logout"""
    logout_user()
    flash('You have been logged out successfully', 'info')
    return redirect(url_for('home'))

# API Routes

@app.route('/api/alerts')
def get_alerts():
    """Get alerts with pagination"""
    try:
        page = request.args.get('page', 1, type=int)
        per_page = request.args.get('limit', 10, type=int)
        system = request.args.get('system')
        severity = request.args.get('severity')
        resolved = request.args.get('resolved')
        
        query = Alert.query
        
        if system:
            query = query.filter_by(system_name=system)
        if severity:
            query = query.filter_by(severity=severity)
        if resolved is not None:
            resolved_bool = resolved.lower() == 'true'
            query = query.filter_by(is_resolved=resolved_bool)
        
        alerts = query.order_by(Alert.created_at.desc()).paginate(
            page=page, per_page=per_page, error_out=False
        )
        
        return jsonify({
            'success': True,
            'data': [{
                'id': alert.id,
                'system_name': alert.system_name,
                'alert_type': alert.alert_type,
                'severity': alert.severity,
                'title': alert.title,
                'description': alert.description,
                'source_ip': alert.source_ip,
                'is_resolved': alert.is_resolved,
                'created_at': alert.created_at.isoformat(),
                'updated_at': alert.updated_at.isoformat()
            } for alert in alerts.items],
            'pagination': {
                'page': alerts.page,
                'pages': alerts.pages,
                'per_page': alerts.per_page,
                'total': alerts.total
            }
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/logs', methods=['GET', 'POST'])
def logs_api():
    """Get logs with pagination or create new log"""
    if request.method == 'GET':
        """Get logs with pagination"""
        try:
            page = request.args.get('page', 1, type=int)
            per_page = request.args.get('limit', 10, type=int)
            system = request.args.get('system')
            level = request.args.get('level')
            
            query = Log.query
            
            if system:
                query = query.filter_by(system_name=system)
            if level:
                query = query.filter_by(log_level=level.upper())
            
            logs = query.order_by(Log.created_at.desc()).paginate(
                page=page, per_page=per_page, error_out=False
            )
            
            return jsonify({
                'success': True,
                'data': [{
                    'id': log.id,
                    'system_name': log.system_name,
                    'log_level': log.log_level,
                    'message': log.message,
                    'source': log.source,
                    'created_at': log.created_at.isoformat()
                } for log in logs.items],
                'pagination': {
                    'page': logs.page,
                    'pages': logs.pages,
                    'per_page': logs.per_page,
                    'total': logs.total
                }
            })
        except Exception as e:
            return jsonify({'success': False, 'error': str(e)}), 500
    
    elif request.method == 'POST':
        """Create new log entry"""
        try:
            data = request.json
            
            # Validate required fields
            required_fields = ['system_name', 'log_level', 'message']
            for field in required_fields:
                if field not in data:
                    return jsonify({
                        'success': False, 
                        'error': f'Missing required field: {field}'
                    }), 400
            
            # Create new log
            log = Log(
                system_name=data['system_name'],
                log_level=data['log_level'].upper(),
                message=data['message'],
                source=data.get('source', 'api'),
                created_at=datetime.now()
            )
            
            db.session.add(log)
            db.session.commit()
            
            # تصنيف اللوج تلقائياً بالذكاء الاصطناعي الموحد
            classification_result = unified_classifier.classify_log({
                'message': data['message'],
                'system_name': data['system_name'],
                'source_ip': data.get('source_ip'),
                'log_level': data['log_level']
            })
            
            # حفظ نتيجة التصنيف في جدول Prediction
            prediction = Prediction(
                system_name=data['system_name'],
                prediction_type='threat_detection',
                confidence=classification_result['confidence'],
                result=f"threat_level_{classification_result['risk_level']}" if classification_result['prediction'] == 1 else 'normal',
                input_data=f"log_id:{log.id}",
                created_at=datetime.now()
            )
            db.session.add(prediction)
            db.session.commit()
            
            # إنشاء تنبيه إذا كان هناك تهديد
            if classification_result['prediction'] == 1 and classification_result['confidence'] > 0.6:
                alert = Alert(
                    system_name=data['system_name'],
                    alert_type='ai_threat_detection',
                    severity=classification_result['risk_level'],
                    title=f"تم اكتشاف تهديد محتمل - {classification_result['risk_level']}",
                    description=f"النموذج الذكي اكتشف تهديد في اللوج: {data['message'][:100]}...",
                    source_ip=data.get('source_ip', 'unknown')
                )
                db.session.add(alert)
                db.session.commit()
            
            return jsonify({
                'success': True,
                'message': 'Log created successfully',
                'log_id': log.id,
                'ai_classification': classification_result,
                'data': {
                    'id': log.id,
                    'system_name': log.system_name,
                    'log_level': log.log_level,
                    'message': log.message,
                    'source': log.source,
                    'created_at': log.created_at.isoformat()
                }
            }), 201
            
        except Exception as e:
            db.session.rollback()
            return jsonify({'success': False, 'error': str(e)}), 500


@app.route('/api/logs/<int:log_id>', methods=['GET'])
def get_log_by_id(log_id: int):
    """Get full details for a single log, including AI prediction if available"""
    try:
        log = Log.query.get(log_id)
        if not log:
            return jsonify({'success': False, 'error': 'Log not found'}), 404

        prediction = Prediction.query.filter(
            Prediction.input_data.contains(f"log_id:{log.id}")
        ).order_by(Prediction.created_at.desc()).first()

        ai_classification = None
        ai_confidence = None
        if prediction:
            ai_classification = prediction.result
            ai_confidence = prediction.confidence

        return jsonify({
            'success': True,
            'data': {
                'id': log.id,
                'system_name': log.system_name,
                'log_level': log.log_level,
                'message': log.message,
                'source': log.source,
                'source_ip': log.source_ip,
                'destination_ip': log.destination_ip,
                'protocol': log.protocol,
                'created_at': log.created_at.isoformat(),
                'ai_classification': ai_classification,
                'ai_confidence': ai_confidence
            }
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/ai/classify', methods=['POST'])
def classify_log_ai():
    """تصنيف لوج باستخدام الذكاء الاصطناعي"""
    try:
        data = request.json
        
        # التحقق من البيانات المطلوبة
        if 'message' not in data:
            return jsonify({
                'success': False, 
                'error': 'Missing required field: message'
            }), 400
        
        # تصنيف البيانات بالنموذج الموحد
        classification_result = unified_classifier.classify_log({
            'message': data['message'],
            'system_name': data.get('system_name', 'unknown'),
            'source_ip': data.get('source_ip'),
            'log_level': data.get('log_level', 'INFO')
        })
        
        return jsonify({
            'success': True,
            'classification': classification_result
        })
        
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/ai/predictions')
def get_ai_predictions():
    """الحصول على تنبؤات الذكاء الاصطناعي"""
    try:
        page = request.args.get('page', 1, type=int)
        per_page = request.args.get('limit', 10, type=int)
        system = request.args.get('system')
        
        query = Prediction.query
        
        if system:
            query = query.filter_by(system_name=system)
        
        predictions = query.order_by(Prediction.created_at.desc()).paginate(
            page=page, per_page=per_page, error_out=False
        )
        
        # إذا لم توجد تنبؤات، قم بإنشاء بيانات تجريبية للاختبار الأولي فقط
        if predictions.total == 0:
            print("📊 إنشاء بيانات تجريبية للاختبار الأولي...")
            create_realistic_sample_data()
            # إعادة جلب البيانات بعد إنشاء العينات
            predictions = query.order_by(Prediction.created_at.desc()).paginate(
                page=page, per_page=per_page, error_out=False
            )
        else:
            print("✅ البيانات الحقيقية متوفرة - النظام يعمل في الوضع المباشر")
        
        return jsonify({
            'success': True,
            'data': [{
                'id': pred.id,
                'system_name': pred.system_name,
                'prediction_type': pred.prediction_type,
                'confidence': pred.confidence,
                'result': pred.result,
                'input_data': pred.input_data,
                'created_at': pred.created_at.isoformat()
            } for pred in predictions.items],
            'pagination': {
                'page': predictions.page,
                'pages': predictions.pages,
                'per_page': predictions.per_page,
                'total': predictions.total
            }
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/ai/stats')
def get_ai_stats():
    """إحصائيات الذكاء الاصطناعي"""
    try:
        # إحصائيات التنبؤات
        total_predictions = Prediction.query.count()
        threat_predictions = Prediction.query.filter(Prediction.result != 'normal').count()
        normal_predictions = total_predictions - threat_predictions
        
        # إحصائيات حسب النظام
        bank_threats = Prediction.query.filter_by(system_name='bank').filter(Prediction.result != 'normal').count()
        
        # إحصائيات مستوى التهديد
        critical_threats = Prediction.query.filter(Prediction.result.like('%critical%')).count()
        high_threats = Prediction.query.filter(Prediction.result.like('%high%')).count()
        medium_threats = Prediction.query.filter(Prediction.result.like('%medium%')).count()
        low_threats = Prediction.query.filter(Prediction.result.like('%low%')).count()
        
        # إحصائيات أنواع الهجمات
        attack_types = {
            'sql_injection': 0,
            'brute_force': 0,
            'malware': 0,
            'phishing': 0,
            'ddos': 0,
            'other': 0
        }
        
        # تحليل أنواع الهجمات من البيانات
        threat_predictions_data = Prediction.query.filter(Prediction.result != 'normal').all()
        for pred in threat_predictions_data:
            input_data = (pred.input_data or '').lower()
            if 'sql' in input_data or 'injection' in input_data:
                attack_types['sql_injection'] += 1
            elif 'brute' in input_data or 'force' in input_data:
                attack_types['brute_force'] += 1
            elif 'malware' in input_data or 'virus' in input_data:
                attack_types['malware'] += 1
            elif 'phishing' in input_data:
                attack_types['phishing'] += 1
            elif 'ddos' in input_data:
                attack_types['ddos'] += 1
            else:
                attack_types['other'] += 1
        
        # إحصائيات البلوك
        blocked_ips = Alert.query.filter_by(alert_type='ip_blocked').count()
        
        # معلومات النموذج الموحد
        model_info = unified_classifier.get_model_info()
        
        return jsonify({
            'success': True,
            'data': {
                'total_predictions': total_predictions,
                'threat_detections': threat_predictions,
                'normal_classifications': normal_predictions,
                'blocked_ips': blocked_ips,
                'threat_by_system': {
                    'bank': bank_threats
                },
                'threat_levels': {
                    'critical': critical_threats,
                    'high': high_threats,
                    'medium': medium_threats,
                    'low': low_threats
                },
                'attack_types': attack_types,
                'model_info': model_info
            }
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/ai/model-info')
def get_model_info():
    """معلومات النموذج"""
    try:
        model_info = unified_classifier.get_model_info()
        return jsonify({
            'success': True,
            'model_info': model_info
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/ai/auto-block-settings', methods=['POST'])
def update_auto_block_settings():
    """تحديث إعدادات البلوك التلقائي"""
    try:
        data = request.json or request.form
        enabled = data.get('enabled', 'false').lower() == 'true'
        threshold = float(data.get('threshold', 0.6))
        
        # حفظ الإعدادات في قاعدة البيانات أو ملف إعداد
        # للبساطة سنحفظها في متغير عام
        app.config['AUTO_BLOCK_ENABLED'] = enabled
        app.config['AUTO_BLOCK_THRESHOLD'] = threshold
        
        return jsonify({
            'success': True,
            'message': 'Auto-block settings updated',
            'settings': {
                'enabled': enabled,
                'threshold': threshold
            }
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/ai/block-ip', methods=['POST'])
def block_ip():
    """حظر IP بناءً على prediction"""
    try:
        data = request.json or request.form
        prediction_id = data.get('prediction_id')
        
        if not prediction_id:
            return jsonify({'success': False, 'error': 'Missing prediction_id'}), 400
        
        # البحث عن الـ prediction
        prediction = Prediction.query.get(prediction_id)
        if not prediction:
            return jsonify({'success': False, 'error': 'Prediction not found'}), 404
        
        # استخراج IP من input_data أو من السياق
        # للبساطة سنفترض أن IP موجود في input_data
        ip_to_block = "unknown"  # يجب استخراجه من البيانات الحقيقية
        
        # إنشاء تنبيه للبلوك
        block_alert = Alert(
            system_name=prediction.system_name,
            alert_type='ip_blocked',
            severity='high',
            title=f'IP Blocked by AI: {ip_to_block}',
            description=f'IP {ip_to_block} blocked due to AI threat detection (Confidence: {prediction.confidence:.2%})',
            source_ip=ip_to_block
        )
        db.session.add(block_alert)
        db.session.commit()
        
        return jsonify({
            'success': True,
            'message': f'IP {ip_to_block} blocked successfully',
            'blocked_ip': ip_to_block,
            'alert_id': block_alert.id
        })
        
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/ai/export-analysis')
def export_analysis():
    """تصدير تحليل الهجمات"""
    try:
        # جلب البيانات
        predictions = Prediction.query.order_by(Prediction.created_at.desc()).limit(1000).all()
        
        # تحويل لـ CSV format
        import io
        import csv
        
        output = io.StringIO()
        writer = csv.writer(output)
        
        # كتابة العناوين
        writer.writerow(['ID', 'Timestamp', 'System', 'Prediction Type', 'Result', 'Confidence', 'Input Data'])
        
        # كتابة البيانات
        for pred in predictions:
            writer.writerow([
                pred.id,
                pred.created_at.isoformat(),
                pred.system_name,
                pred.prediction_type,
                pred.result,
                pred.confidence,
                pred.input_data
            ])
        
        output.seek(0)
        
        from flask import Response
        return Response(
            output.getvalue(),
            mimetype='text/csv',
            headers={'Content-Disposition': 'attachment; filename=ai_analysis_export.csv'}
        )
        
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/devices')
@login_required
def get_devices():
    """Get devices with pagination"""
    try:
        page = request.args.get('page', 1, type=int)
        per_page = request.args.get('limit', 10, type=int)
        system = request.args.get('system')
        status = request.args.get('status')
        
        query = Device.query
        
        if system:
            query = query.filter_by(system_name=system)
        if status:
            query = query.filter_by(status=status)
        
        devices = query.order_by(Device.last_seen.desc()).paginate(
            page=page, per_page=per_page, error_out=False
        )
        
        return jsonify({
            'success': True,
            'devices': [{
                'id': device.id,
                'device_name': device.device_name,
                'device_type': device.device_type,
                'system_name': device.system_name,
                'ip_address': device.ip_address,
                'status': device.status,
                'last_seen': device.last_seen.isoformat(),
                'created_at': device.created_at.isoformat()
            } for device in devices.items],
            'pagination': {
                'page': devices.page,
                'pages': devices.pages,
                'per_page': devices.per_page,
                'total': devices.total
            }
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/system-health')
def get_system_health():
    """Get system health data"""
    try:
        system = request.args.get('system')
        
        query = SystemHealth.query
        
        if system:
            query = query.filter_by(system_name=system)
        
        health_data = query.order_by(SystemHealth.created_at.desc()).limit(100).all()
        
        return jsonify({
            'success': True,
            'data': [{
                'id': health.id,
                'system_name': health.system_name,
                'status': health.status,
                'cpu_usage': health.cpu_usage,
                'memory_usage': health.memory_usage,
                'disk_usage': health.disk_usage,
                'network_latency': health.network_latency,
                'response_time': health.response_time,
                'uptime_seconds': health.uptime_seconds,
                'created_at': health.created_at.isoformat()
            } for health in health_data]
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/dashboard-stats')
def get_dashboard_stats():
    """Get dashboard statistics without authentication"""
    try:
        # Get critical alerts count
        critical_alerts = Alert.query.filter_by(severity='critical').count()
        
        # Get online devices count
        online_devices = Device.query.filter_by(status='online').count()
        
        # Get recent logs count
        recent_logs = Log.query.count()
        
        # Get system health percentage
        health_data = SystemHealth.query.order_by(SystemHealth.created_at.desc()).limit(3).all()
        if health_data:
            total_health = 0
            for health in health_data:
                # Calculate health score based on resource usage
                cpu_score = max(0, 100 - health.cpu_usage)
                memory_score = max(0, 100 - health.memory_usage)
                disk_score = max(0, 100 - health.disk_usage)
                avg_score = (cpu_score + memory_score + disk_score) / 3
                total_health += avg_score
            system_health = int(total_health / len(health_data))
        else:
            system_health = 0
        
        # Get system-specific statistics
        bank_alerts = Alert.query.filter_by(system_name='bank').count()
        hospital_alerts = Alert.query.filter_by(system_name='hospital').count()
        airport_alerts = Alert.query.filter_by(system_name='airport').count()
        
        bank_devices = Device.query.filter_by(system_name='bank').count()
        hospital_devices = Device.query.filter_by(system_name='hospital').count()
        airport_devices = Device.query.filter_by(system_name='airport').count()
        
        return jsonify({
            'success': True,
            'data': {
                'alerts': {
                    'critical': critical_alerts,
                    'high': Alert.query.filter_by(severity='high').count(),
                    'medium': Alert.query.filter_by(severity='medium').count(),
                    'low': Alert.query.filter_by(severity='low').count()
                },
                'devices': {
                    'online': online_devices,
                    'total': Device.query.count()
                },
                'logs': {
                    'last_24h': recent_logs
                },
                'system_health': system_health,
                'systems': {
                    'bank': {
                        'alerts': bank_alerts,
                        'devices': bank_devices,
                        'online': Device.query.filter_by(system_name='bank', status='online').count()
                    },
                    'hospital': {
                        'alerts': hospital_alerts,
                        'devices': hospital_devices,
                        'online': Device.query.filter_by(system_name='hospital', status='online').count()
                    },
                    'airport': {
                        'alerts': airport_alerts,
                        'devices': airport_devices,
                        'online': Device.query.filter_by(system_name='airport', status='online').count()
                    }
                }
            }
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/system-activity-chart')
def get_system_activity_chart():
    """Get system activity data for pie chart"""
    try:
        # Get activity data by system
        bank_activity = {
            'alerts': Alert.query.filter_by(system_name='bank').count(),
            'devices': Device.query.filter_by(system_name='bank').count(),
            'logs': Log.query.filter_by(system_name='bank').count()
        }
        
        hospital_activity = {
            'alerts': Alert.query.filter_by(system_name='hospital').count(),
            'devices': Device.query.filter_by(system_name='hospital').count(),
            'logs': Log.query.filter_by(system_name='hospital').count()
        }
        
        airport_activity = {
            'alerts': Alert.query.filter_by(system_name='airport').count(),
            'devices': Device.query.filter_by(system_name='airport').count(),
            'logs': Log.query.filter_by(system_name='airport').count()
        }
        
        # Calculate total activity for each system
        bank_total = bank_activity['alerts'] + bank_activity['devices'] + bank_activity['logs']
        hospital_total = hospital_activity['alerts'] + hospital_activity['devices'] + hospital_activity['logs']
        airport_total = airport_activity['alerts'] + airport_activity['devices'] + airport_activity['logs']
        
        # Get alert severity distribution
        critical_alerts = Alert.query.filter_by(severity='critical').count()
        high_alerts = Alert.query.filter_by(severity='high').count()
        medium_alerts = Alert.query.filter_by(severity='medium').count()
        low_alerts = Alert.query.filter_by(severity='low').count()
        
        return jsonify({
            'success': True,
            'data': {
                'system_activity': [
                    {'system': 'Bank', 'activity': bank_total},
                    {'system': 'Hospital', 'activity': hospital_total},
                    {'system': 'Airport', 'activity': airport_total}
                ],
                'alert_severity': [
                    {'severity': 'Critical', 'count': critical_alerts},
                    {'severity': 'High', 'count': high_alerts},
                    {'severity': 'Medium', 'count': medium_alerts},
                    {'severity': 'Low', 'count': low_alerts}
                ],
                'device_status': [
                    {'status': 'Online', 'count': Device.query.filter_by(status='online').count()},
                    {'status': 'Offline', 'count': Device.query.filter_by(status='offline').count()}
                ]
            }
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/public/alerts')
def get_public_alerts():
    """Get alerts without authentication"""
    try:
        page = request.args.get('page', 1, type=int)
        per_page = request.args.get('limit', 10, type=int)
        system = request.args.get('system')
        severity = request.args.get('severity')
        
        query = Alert.query
        
        if system:
            query = query.filter_by(system_name=system)
        if severity:
            query = query.filter_by(severity=severity)
        
        alerts = query.order_by(Alert.created_at.desc()).paginate(
            page=page, per_page=per_page, error_out=False
        )
        
        return jsonify({
            'success': True,
            'alerts': [{
                'id': alert.id,
                'system_name': alert.system_name,
                'alert_type': alert.alert_type,
                'severity': alert.severity,
                'title': alert.title,
                'description': alert.description,
                'source_ip': alert.source_ip,
                'is_resolved': alert.is_resolved,
                'created_at': alert.created_at.isoformat(),
                'updated_at': alert.updated_at.isoformat()
            } for alert in alerts.items],
            'pagination': {
                'page': alerts.page,
                'pages': alerts.pages,
                'per_page': alerts.per_page,
                'total': alerts.total
            }
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/public/logs')
def get_public_logs():
    """Get logs without authentication"""
    try:
        page = request.args.get('page', 1, type=int)
        per_page = request.args.get('limit', 10, type=int)
        system = request.args.get('system')
        level = request.args.get('level')
        
        query = Log.query
        
        if system:
            query = query.filter_by(system_name=system)
        if level:
            query = query.filter_by(log_level=level.upper())
        
        logs = query.order_by(Log.created_at.desc()).paginate(
            page=page, per_page=per_page, error_out=False
        )
        
        return jsonify({
            'success': True,
            'logs': [{
                'id': log.id,
                'system_name': log.system_name,
                'log_level': log.log_level,
                'message': log.message,
                'source': log.source,
                'created_at': log.created_at.isoformat()
            } for log in logs.items],
            'pagination': {
                'page': logs.page,
                'pages': logs.pages,
                'per_page': logs.per_page,
                'total': logs.total
            }
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/public/devices')
def get_public_devices():
    """Get devices without authentication"""
    try:
        page = request.args.get('page', 1, type=int)
        per_page = request.args.get('limit', 10, type=int)
        system = request.args.get('system')
        status = request.args.get('status')
        
        query = Device.query
        
        if system:
            query = query.filter_by(system_name=system)
        if status:
            query = query.filter_by(status=status)
        
        devices = query.order_by(Device.last_seen.desc()).paginate(
            page=page, per_page=per_page, error_out=False
        )
        
        return jsonify({
            'success': True,
            'devices': [{
                'id': device.id,
                'device_name': device.device_name,
                'device_type': device.device_type,
                'system_name': device.system_name,
                'ip_address': device.ip_address,
                'status': device.status,
                'last_seen': device.last_seen.isoformat(),
                'created_at': device.created_at.isoformat()
            } for device in devices.items],
            'pagination': {
                'page': devices.page,
                'pages': devices.pages,
                'per_page': devices.per_page,
                'total': devices.total
            }
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/public/system-health')
def get_public_system_health():
    """Get system health data without authentication"""
    try:
        system = request.args.get('system')
        
        query = SystemHealth.query
        
        if system:
            query = query.filter_by(system_name=system)
        
        health_data = query.order_by(SystemHealth.created_at.desc()).limit(100).all()
        
        return jsonify({
            'success': True,
            'health': [{
                'id': health.id,
                'system_name': health.system_name,
                'status': health.status,
                'cpu_usage': health.cpu_usage,
                'memory_usage': health.memory_usage,
                'disk_usage': health.disk_usage,
                'network_latency': health.network_latency,
                'response_time': health.response_time,
                'uptime_seconds': health.uptime_seconds,
                'created_at': health.created_at.isoformat()
            } for health in health_data]
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

# Socket.IO Events
@socketio.on('connect')
def handle_connect():
    """Handle client connection"""
    print(f'Client connected: {request.sid}')

@socketio.on('disconnect')
def handle_disconnect():
    """Handle client disconnection"""
    print(f'Client disconnected: {request.sid}')

@socketio.on('join_dashboard')
def handle_join_dashboard():
    """Handle dashboard join event"""
    print(f'Client joined dashboard: {request.sid}')

def simulate_live_data():
    """Simulate live data for demonstration"""
    # يمكنك تعطيل المحاكاة بتغيير هذا المتغير إلى False
    ENABLE_SIMULATION = False  # تغيير إلى False لإيقاف المحاكاة
    
    if not ENABLE_SIMULATION:
        print("⚠️ المحاكاة التلقائية معطلة")
        return
        
    with app.app_context():
        while True:
            try:
                # Simulate system health updates
                systems = ['bank', 'hospital', 'airport']
                for system in systems:
                    health = SystemHealth(
                        system_name=system,
                        status=random.choice(['healthy', 'warning', 'critical']),
                        cpu_usage=random.uniform(20, 95),
                        memory_usage=random.uniform(30, 90),
                        disk_usage=random.uniform(25, 80),
                        network_latency=random.uniform(5, 100),
                        response_time=random.uniform(50, 500),
                        uptime_seconds=random.randint(3600, 86400)
                    )
                    db.session.add(health)
                
                # Simulate random alerts
                if random.random() < 0.1:  # 10% probability
                    alert_types = ['security_breach', 'system_failure', 'performance_issue', 'network_anomaly']
                    severities = ['low', 'medium', 'high', 'critical']
                    
                    alert = Alert(
                        system_name=random.choice(systems),
                        alert_type=random.choice(alert_types),
                        severity=random.choice(severities),
                        title=f"Test Alert - {datetime.now().strftime('%H:%M:%S')}",
                        description="This is a test alert for demonstration",
                        source_ip=f"192.168.1.{random.randint(1, 255)}"
                    )
                    db.session.add(alert)
                
                # Simulate new logs
                log_levels = ['INFO', 'WARNING', 'ERROR', 'CRITICAL']
                log = Log(
                    system_name=random.choice(systems),
                    log_level=random.choice(log_levels),
                    message=f"Test log entry - {datetime.now().strftime('%H:%M:%S')}",
                    source="simulation_service"
                )
                db.session.add(log)
                
                db.session.commit()
                
                # Send data to connected clients
                socketio.emit('dashboard_update', {
                    'timestamp': datetime.now().isoformat(),
                    'type': 'live_data'
                })
                
            except Exception as e:
                print(f"Error in simulation: {e}")
            
            time.sleep(30)  # Update every 30 seconds

# Route for attack dashboard
@app.route('/attack-dashboard')
@login_required
def attack_dashboard():
    """صفحة لوحة مراقبة الهجمات"""
    return render_template('attack_dashboard.html')

@app.route('/ai-dashboard')
@login_required
def ai_dashboard():
    """صفحة لوحة الذكاء الاصطناعي"""
    return render_template('ai_dashboard.html')

@app.route('/recent-logs')
@login_required
def recent_logs():
    """صفحة سجلات الأحداث الحديثة"""
    return render_template('recent_logs.html')

@app.route('/new-ai-model')
@login_required
def new_ai_model():
    """صفحة نموذج الذكاء الاصطناعي الجديد"""
    return render_template('new_ai_model.html')

@app.route('/profile')
@login_required
def profile():
    """User profile page"""
    return render_template('profile.html')

@app.route('/settings')
@login_required
def settings():
    """System settings page"""
    return render_template('settings.html')

# API Routes for Profile and Settings
@app.route('/api/profile/update', methods=['POST'])
@login_required
def update_profile():
    """Update user profile information"""
    try:
        data = request.json
        user = current_user
        
        # Update user information
        if 'full_name' in data:
            user.full_name = data['full_name']
        if 'email' in data:
            user.email = data['email']
        if 'username' in data:
            user.username = data['username']
        
        user.updated_at = datetime.utcnow()
        db.session.commit()
        
        return jsonify({
            'success': True,
            'message': 'Profile updated successfully',
            'data': {
                'full_name': user.full_name,
                'username': user.username,
                'email': user.email,
                'updated_at': user.updated_at.isoformat()
            }
        })
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/profile/change-password', methods=['POST'])
@login_required
def change_password():
    """Change user password"""
    try:
        data = request.json
        current_password = data.get('current_password')
        new_password = data.get('new_password')
        
        # Verify current password
        if not check_password_hash_custom(current_user.hashed_password, current_password):
            return jsonify({'success': False, 'error': 'Current password is incorrect'}), 400
        
        # Validate new password
        if len(new_password) < 8:
            return jsonify({'success': False, 'error': 'Password must be at least 8 characters long'}), 400
        
        # Update password
        salt = os.urandom(16).hex()
        hash_obj = hashlib.sha256()
        hash_obj.update((new_password + salt).encode('utf-8'))
        password_hash = f"sha256${salt}${hash_obj.hexdigest()}"
        
        current_user.hashed_password = password_hash
        current_user.updated_at = datetime.utcnow()
        db.session.commit()
        
        return jsonify({
            'success': True,
            'message': 'Password changed successfully'
        })
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/settings/save', methods=['POST'])
@login_required
def save_settings():
    """Save user settings"""
    try:
        data = request.json
        settings_type = data.get('type')
        settings_data = data.get('settings', {})
        
        # Here you would typically save to a user_settings table
        # For now, we'll just return success
        
        return jsonify({
            'success': True,
            'message': f'{settings_type} settings saved successfully',
            'settings': settings_data
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/settings/export')
@login_required
def export_settings():
    """Export user settings as JSON"""
    try:
        # Get current settings (you would fetch from database)
        settings = {
            'general': {
                'timezone': 'UTC+2',
                'language': 'en',
                'theme': 'dark',
                'notifications': True,
                'auto_refresh': True
            },
            'security': {
                'session_timeout': 30,
                'require_2fa': False,
                'login_alerts': True,
                'ip_whitelist': False
            },
            'dashboard': {
                'refresh_interval': 30,
                'default_view': 'overview',
                'show_charts': True,
                'compact_mode': False
            },
            'ai': {
                'sensitivity': 'medium',
                'auto_block': True,
                'notifications': True,
                'confidence_threshold': 75
            },
            'notifications': {
                'email_alerts': True,
                'browser_notifications': True,
                'critical_only': False,
                'frequency': 'immediate'
            }
        }
        
        return jsonify({
            'success': True,
            'settings': settings
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/settings/import', methods=['POST'])
@login_required
def import_settings():
    """Import user settings from JSON"""
    try:
        data = request.json
        settings = data.get('settings', {})
        
        # Here you would validate and save settings to database
        # For now, we'll just return success
        
        return jsonify({
            'success': True,
            'message': 'Settings imported successfully',
            'settings': settings
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

# API Routes for attack events
@app.route("/api/attack", methods=["POST"])
def receive_attack():
    """استقبال حدث هجوم من أي نظام"""
    try:
        data = request.json
        
        # التحقق من البيانات المطلوبة
        required_fields = ["system_name", "attacker_ip", "target_ip", "attack_type"]
        for field in required_fields:
            if field not in data:
                return jsonify({
                    "status": "error", 
                    "message": f"Missing required field: {field}"
                }), 400
        
        # إضافة timestamp إذا لم يكن موجود
        if "timestamp" not in data:
            data["timestamp"] = datetime.now().isoformat()
        
        # حفظ الحدث في قاعدة البيانات
        alert = Alert(
            system_name=data["system_name"],
            alert_type=data["attack_type"],
            severity=data.get("severity", "Medium"),
            title=f"هجوم {data['attack_type']} من {data['attacker_ip']}",
            description=data.get("description", ""),
            source_ip=data["attacker_ip"]
        )
        db.session.add(alert)
        db.session.commit()
        
        print(f"Received attack event: {data}")
        
        return jsonify({
            "status": "success", 
            "message": "Attack event received successfully",
            "event_id": alert.id
        })
        
    except Exception as e:
        return jsonify({
            "status": "error", 
            "message": f"Error processing request: {str(e)}"
        }), 500

@app.route("/api/attacks", methods=["GET"])
def get_attacks():
    """استرجاع جميع الأحداث"""
    try:
        # فلترة حسب system_name إذا تم تمريرها
        system_name = request.args.get('system_name')
        if system_name:
            alerts = Alert.query.filter_by(system_name=system_name).order_by(Alert.created_at.desc()).all()
        else:
            alerts = Alert.query.order_by(Alert.created_at.desc()).all()
        
        events = []
        for alert in alerts:
            events.append({
                "id": alert.id,
                "system_name": alert.system_name,
                "attack_type": alert.alert_type,
                "attacker_ip": alert.source_ip,
                "target_ip": "192.168.1.100",  # يمكن تغييرها حسب الحاجة
                "severity": alert.severity,
                "timestamp": alert.created_at.isoformat(),
                "description": alert.description
            })
        
        return jsonify(events)
        
    except Exception as e:
        return jsonify({
            "status": "error", 
            "message": f"Error retrieving events: {str(e)}"
        }), 500

@app.route("/api/attacks/stats", methods=["GET"])
def get_attack_stats():
    """إحصائيات الهجمات"""
    try:
        total_attacks = Alert.query.count()
        
        # إحصائيات حسب النظام
        systems = {}
        attack_types = {}
        
        alerts = Alert.query.all()
        for alert in alerts:
            system = alert.system_name
            attack_type = alert.alert_type
            
            systems[system] = systems.get(system, 0) + 1
            attack_types[attack_type] = attack_types.get(attack_type, 0) + 1
        
        return jsonify({
            "total_attacks": total_attacks,
            "systems": systems,
            "attack_types": attack_types
        })
        
    except Exception as e:
        return jsonify({
            "status": "error", 
            "message": f"Error calculating stats: {str(e)}"
        }), 500

@app.route("/api/health", methods=["GET"])
def health_check():
    """فحص حالة الخدمة"""
    return jsonify({
        "status": "healthy",
        "timestamp": datetime.now().isoformat(),
        "total_events": Alert.query.count()
    })

# ============ RECENT LOGS API ROUTES ============

@app.route('/api/recent-logs')
def get_recent_logs():
    """Get recent logs with filtering, pagination, and AI analysis"""
    try:
        page = request.args.get('page', 1, type=int)
        per_page = request.args.get('limit', 20, type=int)
        system = request.args.get('system')
        level = request.args.get('level')
        search = request.args.get('search')
        start_date = request.args.get('start_date')
        end_date = request.args.get('end_date')
        
        query = Log.query
        
        # Apply filters
        if system:
            query = query.filter_by(system_name=system)
        if level:
            query = query.filter_by(log_level=level.upper())
        if search:
            like = f"%{search}%"
            query = query.filter(
                or_(
                    Log.message.ilike(like),
                    Log.source.ilike(like),
                    Log.source_ip.ilike(like),
                    Log.destination_ip.ilike(like),
                    Log.protocol.ilike(like)
                )
            )
        if start_date:
            start_dt = datetime.strptime(start_date, '%Y-%m-%d')
            query = query.filter(Log.created_at >= start_dt)
        if end_date:
            end_dt = datetime.strptime(end_date, '%Y-%m-%d')
            query = query.filter(Log.created_at <= end_dt)
        
        logs = query.order_by(Log.created_at.desc()).paginate(
            page=page, per_page=per_page, error_out=False
        )
        
        # Get AI classifications for logs
        log_data = []
        for log in logs.items:
            # Prefer the IP parsed from message/source text so both columns align
            try:
                import re
                text_for_ip = f"{log.message or ''} {log.source or ''}"
                ips_in_text = re.findall(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b", text_for_ip)
                message_ip = ips_in_text[0] if ips_in_text else None
            except Exception:
                message_ip = None

            # Get AI prediction for this log
            prediction = Prediction.query.filter(
                Prediction.input_data.contains(f"log_id:{log.id}")
            ).first()
            
            ai_classification = "Normal"
            confidence = 0.0
            
            if prediction:
                ai_classification = prediction.result
                confidence = prediction.confidence
                # إذا كانت النتيجة المخزنة "normal" وثقتها مرتفعة بشكل غير مفيد، استخدم تصنيف نصي فوري لعرض أوضح
                if (isinstance(ai_classification, str) and ai_classification.lower() == 'normal') and confidence >= 0.75:
                    text_cls = unified_classifier.classify_text_message(log.message)
                    ai_classification = text_cls.get('category', ai_classification)
                    confidence = float(text_cls.get('confidence', confidence))
            else:
                # Fallback: classify via unified model if available
                text_cls = unified_classifier.classify_text_message(log.message)
                ai_classification = text_cls.get('category', 'Normal')
                confidence = float(text_cls.get('confidence', 0.0))
            
            # Use the IP from the message if present; otherwise fall back to stored source_ip
            effective_source_ip = message_ip or log.source_ip

            log_data.append({
                'id': log.id,
                'system_name': log.system_name,
                'log_level': log.log_level,
                'message': log.message,
                'source': log.source,
                'source_ip': effective_source_ip,
                'destination_ip': log.destination_ip,
                'protocol': log.protocol,
                'created_at': log.created_at.isoformat(),
                'ai_classification': ai_classification,
                'ai_confidence': confidence
            })
        
        return jsonify({
            'success': True,
            'data': log_data,
            'pagination': {
                'page': logs.page,
                'pages': logs.pages,
                'per_page': logs.per_page,
                'total': logs.total
            }
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/recent-logs/stats')
def get_recent_logs_stats():
    """Get statistics for recent logs page"""
    try:
        # Log level distribution
        level_stats = db.session.query(
            Log.log_level, 
            db.func.count(Log.id).label('count')
        ).group_by(Log.log_level).all()
        
        # AI classification distribution (only real predictions linked to logs)
        ai_stats = db.session.query(
            Prediction.result,
            db.func.count(Prediction.id).label('count')
        ).filter(
            Prediction.input_data.isnot(None),
            Prediction.input_data.like('%log_id:%')
        ).group_by(Prediction.result).all()
        
        # Time series data (logs per hour for last 24 hours)
        time_series = []
        for i in range(24):
            hour_start = datetime.now() - timedelta(hours=i+1)
            hour_end = datetime.now() - timedelta(hours=i)
            count = Log.query.filter(
                Log.created_at >= hour_start,
                Log.created_at < hour_end
            ).count()
            time_series.append({
                'hour': hour_start.strftime('%H:00'),
                'count': count
            })
        
        time_series.reverse()  # Show oldest to newest
        
        return jsonify({
            'success': True,
            'data': {
                'log_levels': [{'level': level, 'count': count} for level, count in level_stats],
                'ai_classifications': [{'category': result, 'count': count} for result, count in ai_stats],
                'time_series': time_series
            }
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/recent-logs/analyze', methods=['POST'])
@login_required
def analyze_log_message():
    """Analyze a log message using AI"""
    try:
        data = request.json
        message = data.get('message', '')
        
        if not message:
            return jsonify({'success': False, 'error': 'Message is required'}), 400
        
        # Use the unified AI classifier
        classification_result = unified_classifier.classify_log({
            'message': message,
            'system_name': data.get('system_name', 'unknown'),
            'source_ip': data.get('source_ip'),
            'log_level': data.get('log_level', 'INFO')
        })
        
        return jsonify({
            'success': True,
            'analysis': {
                'category': classification_result['risk_level'] if classification_result['prediction'] == 1 else 'Normal',
                'confidence': classification_result['confidence'],
                'is_threat': classification_result['prediction'] == 1,
                'risk_level': classification_result['risk_level']
            }
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/recent-logs/export/csv')
@login_required
def export_logs_csv():
    """Export logs to CSV"""
    try:
        # Get filter parameters
        system = request.args.get('system')
        level = request.args.get('level')
        start_date = request.args.get('start_date')
        end_date = request.args.get('end_date')
        
        query = Log.query
        
        if system:
            query = query.filter_by(system_name=system)
        if level:
            query = query.filter_by(log_level=level.upper())
        if start_date:
            start_dt = datetime.strptime(start_date, '%Y-%m-%d')
            query = query.filter(Log.created_at >= start_dt)
        if end_date:
            end_dt = datetime.strptime(end_date, '%Y-%m-%d')
            query = query.filter(Log.created_at <= end_dt)
        
        logs = query.order_by(Log.created_at.desc()).limit(10000).all()
        
        import io
        import csv
        
        output = io.StringIO()
        writer = csv.writer(output)
        
        # Write headers
        writer.writerow(['ID', 'Timestamp', 'System', 'Level', 'Message', 'Source', 'Source IP', 'Destination IP', 'Protocol'])
        
        # Write data
        for log in logs:
            writer.writerow([
                log.id,
                log.created_at.isoformat(),
                log.system_name,
                log.log_level,
                log.message,
                log.source or '',
                log.source_ip or '',
                log.destination_ip or '',
                log.protocol or ''
            ])
        
        output.seek(0)
        
        from flask import Response
        return Response(
            output.getvalue(),
            mimetype='text/csv',
            headers={'Content-Disposition': 'attachment; filename=recent_logs_export.csv'}
        )
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/recent-logs/export/pdf')
@login_required
def export_logs_pdf():
    """Export logs to PDF"""
    try:
        from reportlab.lib.pagesizes import letter
        from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.lib import colors
        from io import BytesIO
        
        # Get filter parameters
        system = request.args.get('system')
        level = request.args.get('level')
        start_date = request.args.get('start_date')
        end_date = request.args.get('end_date')
        
        query = Log.query
        
        if system:
            query = query.filter_by(system_name=system)
        if level:
            query = query.filter_by(log_level=level.upper())
        if start_date:
            start_dt = datetime.strptime(start_date, '%Y-%m-%d')
            query = query.filter(Log.created_at >= start_dt)
        if end_date:
            end_dt = datetime.strptime(end_date, '%Y-%m-%d')
            query = query.filter(Log.created_at <= end_dt)
        
        logs = query.order_by(Log.created_at.desc()).limit(1000).all()
        
        buffer = BytesIO()
        doc = SimpleDocTemplate(buffer, pagesize=letter)
        styles = getSampleStyleSheet()
        story = []
        
        # Title
        title = Paragraph("Recent Logs Report", styles['Title'])
        story.append(title)
        story.append(Spacer(1, 12))
        
        # Table data
        data = [['ID', 'Timestamp', 'System', 'Level', 'Message', 'Source IP']]
        
        for log in logs:
            data.append([
                str(log.id),
                log.created_at.strftime('%Y-%m-%d %H:%M:%S'),
                log.system_name,
                log.log_level,
                log.message[:100] + '...' if len(log.message) > 100 else log.message,
                log.source_ip or 'N/A'
            ])
        
        # Create table
        table = Table(data)
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 14),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
            ('GRID', (0, 0), (-1, -1), 1, colors.black)
        ]))
        
        story.append(table)
        doc.build(story)
        
        buffer.seek(0)
        
        from flask import Response
        return Response(
            buffer.getvalue(),
            mimetype='application/pdf',
            headers={'Content-Disposition': 'attachment; filename=recent_logs_report.pdf'}
        )
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

def create_realistic_sample_data():
    """إنشاء بيانات تجريبية واقعية ومتنوعة"""
    try:
        # بيانات تجريبية واقعية
        sample_data = [
            # بيانات عادية (80% من البيانات)
            {
                'system_name': 'Bank System',
                'message': 'User successfully logged in from 192.168.1.100',
                'log_level': 'INFO',
                'source_ip': '192.168.1.100',
                'expected_result': 'normal',
                'confidence_range': (0.7, 0.9)
            },
            {
                'system_name': 'Bank System',
                'message': 'Database connection established successfully',
                'log_level': 'INFO',
                'source_ip': '192.168.1.50',
                'expected_result': 'normal',
                'confidence_range': (0.8, 0.95)
            },
            {
                'system_name': 'Bank System',
                'message': 'Transaction completed successfully - Amount: $500',
                'log_level': 'INFO',
                'source_ip': '192.168.1.100',
                'expected_result': 'normal',
                'confidence_range': (0.8, 0.95)
            },
            {
                'system_name': 'Bank System',
                'message': 'User session timeout - automatic logout',
                'log_level': 'WARNING',
                'source_ip': '192.168.1.100',
                'expected_result': 'normal',
                'confidence_range': (0.6, 0.8)
            },
            {
                'system_name': 'Bank System',
                'message': 'Backup process completed successfully',
                'log_level': 'INFO',
                'source_ip': '192.168.1.10',
                'expected_result': 'normal',
                'confidence_range': (0.8, 0.95)
            },
            {
                'system_name': 'Bank System',
                'message': 'System maintenance scheduled for tonight',
                'log_level': 'INFO',
                'source_ip': '192.168.1.10',
                'expected_result': 'normal',
                'confidence_range': (0.7, 0.9)
            },
            {
                'system_name': 'Bank System',
                'message': 'User profile updated successfully',
                'log_level': 'INFO',
                'source_ip': '192.168.1.100',
                'expected_result': 'normal',
                'confidence_range': (0.8, 0.95)
            },
            {
                'system_name': 'Bank System',
                'message': 'Email notification sent to user',
                'log_level': 'INFO',
                'source_ip': '192.168.1.50',
                'expected_result': 'normal',
                'confidence_range': (0.7, 0.9)
            },
            
            # بيانات مشبوهة (15% من البيانات)
            {
                'system_name': 'Bank System',
                'message': 'Multiple failed login attempts detected from 203.45.67.89',
                'log_level': 'WARNING',
                'source_ip': '203.45.67.89',
                'expected_result': 'threat_level_medium',
                'confidence_range': (0.6, 0.8)
            },
            {
                'system_name': 'Bank System',
                'message': 'Suspicious SQL query detected: SELECT * FROM users WHERE 1=1',
                'log_level': 'WARNING',
                'source_ip': '192.168.1.200',
                'expected_result': 'threat_level_high',
                'confidence_range': (0.7, 0.9)
            },
            {
                'system_name': 'Bank System',
                'message': 'Unusual network traffic pattern detected',
                'log_level': 'WARNING',
                'source_ip': '10.0.0.15',
                'expected_result': 'threat_level_medium',
                'confidence_range': (0.5, 0.7)
            },
            {
                'system_name': 'Bank System',
                'message': 'File upload with suspicious extension detected: .exe',
                'log_level': 'WARNING',
                'source_ip': '192.168.1.150',
                'expected_result': 'threat_level_high',
                'confidence_range': (0.6, 0.8)
            },
            
            # بيانات حرجة (5% من البيانات)
            {
                'system_name': 'Bank System',
                'message': 'CRITICAL: Unauthorized access attempt to admin panel from 45.67.89.123',
                'log_level': 'CRITICAL',
                'source_ip': '45.67.89.123',
                'expected_result': 'threat_level_critical',
                'confidence_range': (0.8, 0.95)
            },
            {
                'system_name': 'Bank System',
                'message': 'CRITICAL: Potential data breach detected - multiple database queries',
                'log_level': 'CRITICAL',
                'source_ip': '203.45.67.89',
                'expected_result': 'threat_level_critical',
                'confidence_range': (0.85, 0.95)
            }
        ]
        
        # إنشاء تنبؤات متنوعة مع أوقات مختلفة
        import random
        from datetime import datetime, timedelta
        
        for i, data in enumerate(sample_data):
            # إنشاء وقت عشوائي في آخر 24 ساعة
            hours_ago = random.randint(0, 23)
            minutes_ago = random.randint(0, 59)
            created_time = datetime.now() - timedelta(hours=hours_ago, minutes=minutes_ago)
            
            # تحديد الثقة بناءً على النطاق المحدد
            confidence = random.uniform(*data['confidence_range'])
            
            # تصنيف البيانات باستخدام النموذج الموحد
            classification_result = unified_classifier.classify_log({
                'message': data['message'],
                'system_name': data['system_name'],
                'source_ip': data['source_ip'],
                'log_level': data['log_level']
            })
            
            # إنشاء التنبؤ
            prediction = Prediction(
                system_name=data['system_name'],
                prediction_type='threat_detection',
                confidence=classification_result['confidence'],
                result=classification_result['risk_level'] if classification_result['prediction'] == 1 else 'normal',
                input_data=f"log_message: {data['message'][:100]}...",
                created_at=created_time
            )
            db.session.add(prediction)
        
        db.session.commit()
        print("✅ تم إنشاء بيانات تجريبية واقعية")
        
    except Exception as e:
        print(f"❌ خطأ في إنشاء البيانات التجريبية: {e}")
        db.session.rollback()

# Initialize database connection
def init_database():
    """Initialize database connection and verify tables exist"""
    with app.app_context():
        try:
            # Test database connection
            with db.engine.connect() as connection:
                connection.execute(db.text('SELECT 1'))
            print("✅ تم الاتصال بقاعدة البيانات بنجاح!")
            
            # Check if tables exist
            inspector = db.inspect(db.engine)
            existing_tables = inspector.get_table_names()
            
            required_tables = ['users', 'devices', 'logs', 'alerts', 'predictions', 'system_health']
            missing_tables = [table for table in required_tables if table not in existing_tables]
            
            if missing_tables:
                print(f"⚠️ الجداول المفقودة: {', '.join(missing_tables)}")
                print("💡 قم بتشغيل database_setup.py أولاً لإنشاء الجداول")
                return False
            else:
                print("✅ جميع الجداول المطلوبة موجودة")
                
                # Check if admin user exists
                admin_user = User.query.filter_by(username='admin').first()
                if not admin_user:
                    print("👤 إنشاء مستخدم admin...")
                    # Create admin user with custom hash
                    salt = os.urandom(16).hex()
                    hash_obj = hashlib.sha256()
                    hash_obj.update(('admin123' + salt).encode('utf-8'))
                    password_hash = f"sha256${salt}${hash_obj.hexdigest()}"
                    
                    admin_user = User(
                        full_name='System Administrator',
                        username='admin',
                        email='admin@cybersecurity.com',
                        hashed_password=password_hash,
                        is_superuser=True
                    )
                    db.session.add(admin_user)
                    db.session.commit()
                    print("✅ تم إنشاء مستخدم admin")
                else:
                    print("✅ مستخدم admin موجود بالفعل")
                
                return True
                
        except Exception as e:
            print(f"❌ خطأ في الاتصال بقاعدة البيانات: {e}")
            print("💡 تأكد من:")
            print("  1. تشغيل XAMPP وخدمة MySQL")
            print("  2. تشغيل database_setup.py أولاً")
            return False

if __name__ == '__main__':
    # Initialize database connection
    if init_database():
        # المحاكاة التلقائية معطلة - البيانات ستأتي من البنك الحقيقي فقط
        print("ℹ️  المحاكاة التلقائية معطلة - جاهز لاستقبال بيانات حقيقية")
        
        # Run the application
        print("🚀 بدء تشغيل التطبيق...")
        socketio.run(app, debug=True, host='0.0.0.0', port=5000)
    else:
        print("❌ فشل في الاتصال بقاعدة البيانات")
        print("💡 تأكد من تشغيل database_setup.py أولاً")
