# AI Classifier Service
# ربط نموذج UNSW-NB15 بداش بورد الأمن السيبراني

import joblib
import pandas as pd
import numpy as np
from datetime import datetime
import logging
import os

# إعداد الـ logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class CyberSecurityClassifier:
    """
    كلاس للتصنيف باستخدام نموذج UNSW-NB15
    """
    
    def __init__(self, model_path="ai_model/unsw_pipeline_rf.joblib"):
        """
        تحميل النموذج المدرب
        """
        self.model_path = model_path
        self.model = None
        # Optional text classification model (TF-IDF + LogisticRegression)
        self.text_model = None
        self.load_model()
        self._load_text_model()
    
    def load_model(self):
        """
        تحميل النموذج من الملف
        """
        try:
            if os.path.exists(self.model_path):
                self.model = joblib.load(self.model_path)
                logger.info("✅ تم تحميل النموذج بنجاح")
                return True
            else:
                logger.error(f"❌ ملف النموذج غير موجود: {self.model_path}")
                return False
        except Exception as e:
            logger.error(f"❌ خطأ في تحميل النموذج: {e}")
            return False

    def _load_text_model(self):
        """
        تحميل نموذج تصنيف النصوص (TF-IDF + LogisticRegression) إن وجد
        الملف المتوقع: ai_model/multinomial_web_lr.joblib
        """
        try:
            text_model_path = os.path.join("ai_model", "multinomial_web_lr.joblib")
            if os.path.exists(text_model_path):
                obj = joblib.load(text_model_path)
                # يدعم كلا الشكلين: dict يحتوي على pipeline و label_encoder أو pipeline فقط
                if isinstance(obj, dict) and "pipeline" in obj:
                    self.text_model = obj
                else:
                    self.text_model = {"pipeline": obj, "label_encoder": None}
                logger.info("✅ تم تحميل نموذج تصنيف النصوص بنجاح")
                return True
            else:
                logger.warning("ℹ️ ملف نموذج تصنيف النصوص غير موجود (اختياري)")
                return False
        except Exception as e:
            logger.warning(f"⚠️ تعذر تحميل نموذج تصنيف النصوص: {e}")
            return False

    def classify_text_message(self, message: str):
        """
        تصنيف رسالة نصية باستخدام نموذج TF-IDF إن وجد
        يرجع dict يحتوي على category و confidence
        """
        try:
            if not message:
                return {"category": "Normal", "confidence": 0.0}

            if self.text_model and self.text_model.get("pipeline") is not None:
                pipeline = self.text_model["pipeline"]
                le = self.text_model.get("label_encoder")
                proba = None
                try:
                    proba = pipeline.predict_proba([message])[0]
                    pred_idx = int(proba.argmax())
                    confidence = float(proba.max())
                except Exception:
                    # بعض النماذج قد لا تدعم predict_proba
                    pred_idx = int(pipeline.predict([message])[0]) if le else 0
                    confidence = 0.6

                if le is not None:
                    try:
                        category = str(le.inverse_transform([pred_idx])[0])
                    except Exception:
                        category = str(pred_idx)
                else:
                    # إذا لم يوجد label encoder، حاول إرجاع الفئة كقيمة string افتراضية
                    category = str(pred_idx)

                return {"category": category, "confidence": confidence}

            # إذا لم يكن نموذج النصوص متاحاً، استخدم heuristic بسيطة كاحتياطي
            simple = self._simple_classification(self.extract_features_from_log(message, None, None))
            is_threat = simple[0] == 1
            return {"category": "threat" if is_threat else "Normal", "confidence": float(simple[1])}
        except Exception as e:
            logger.warning(f"⚠️ تعذر تصنيف النص: {e}")
            return {"category": "Normal", "confidence": 0.0}
    
    def prepare_log_data(self, log_data):
        """
        تحضير بيانات اللوج للتصنيف
        log_data: dict يحتوي على معلومات اللوج
        """
        try:
            # استخراج المعلومات من اللوج وتحويلها لتنسيق يفهمه النموذج
            # هذا مثال - يجب تعديله حسب بنية البيانات الحقيقية
            
            # مثال لبيانات وهمية (يجب استبدالها ببيانات حقيقية من اللوج)
            sample_data = {
                'dur': 0.1,
                'proto': 'tcp',
                'service': 'http',
                'state': 'FIN',
                'spkts': 10,
                'dpkts': 8,
                'sbytes': 500,
                'dbytes': 300,
                'sttl': 64,
                'dttl': 64,
                'sloss': 0,
                'dloss': 0,
                'sinpkt': 0,
                'dinpkt': 0,
                'sjit': 0,
                'djit': 0,
                'swin': 8192,
                'dwin': 8192,
                'stcpb': 0,
                'dtcpb': 0,
                'tcprtt': 0.1,
                'synack': 0.05,
                'ackdat': 0.02,
                'is_sm_ips_ports': 0,
                'ct_state_ttl': 1,
                'ct_flw_http_mthd': 0,
                'is_ftp_login': 0,
                'ct_ftp_cmd': 0,
                'ct_srv_src': 1,
                'ct_srv_dst': 1,
                'ct_dst_ltm': 1,
                'ct_src_ltm': 1,
                'ct_src_dport_ltm': 1,
                'ct_dst_sport_ltm': 1,
                'ct_dst_src_ltm': 1
            }
            
            # تحويل للـ DataFrame
            df = pd.DataFrame([sample_data])
            return df
            
        except Exception as e:
            logger.error(f"❌ خطأ في تحضير البيانات: {e}")
            return None
    
    def extract_features_from_log(self, log_message, source_ip=None, system_name=None):
        """
        استخراج الخصائص من رسالة اللوج
        """
        features = {}
        
        # تحليل بسيط لرسالة اللوج
        message = log_message.lower()
        
        # خصائص بناءً على محتوى الرسالة - تم تحسينها
        features['has_error'] = 1 if any(word in message for word in ['error', 'خطأ', 'failed', 'فشل', 'failure', 'إخفاق']) else 0
        features['has_warning'] = 1 if any(word in message for word in ['warning', 'تحذير', 'alert', 'تنبيه', 'caution', 'حذر']) else 0
        features['has_login'] = 1 if any(word in message for word in ['login', 'دخول', 'تسجيل', 'auth', 'authentication', 'مصادقة']) else 0
        features['has_attack_keywords'] = 1 if any(word in message for word in ['attack', 'هجوم', 'hack', 'exploit', 'malware', 'virus', 'threat', 'تهديد', 'breach', 'تسريب']) else 0
        features['has_ip'] = 1 if source_ip else 0
        features['message_length'] = len(log_message)
        features['word_count'] = len(log_message.split())
        features['has_special_chars'] = 1 if any(char in message for char in ['<', '>', '&', '"', "'", ';', '(', ')', '{', '}', '[', ']']) else 0
        features['has_numbers'] = 1 if any(char.isdigit() for char in message) else 0
        features['has_uppercase'] = 1 if any(char.isupper() for char in message) else 0
        
        # خصائص النظام
        features['is_bank'] = 1 if system_name == 'bank' else 0
        features['is_critical_system'] = 1 if system_name in ['bank', 'hospital'] else 0
        
        return features
    
    def classify_log(self, log_data):
        """
        تصنيف اللوج والحصول على النتيجة
        """
        try:
            # استخراج الخصائص من اللوج
            features = self.extract_features_from_log(
                log_data.get('message', ''),
                log_data.get('source_ip'),
                log_data.get('system_name')
            )
            
            # محاولة استخدام النموذج الحقيقي
            if self.model:
                try:
                    # تحضير البيانات للنموذج (هذا مثال - يحتاج تعديل حسب UNSW-NB15)
                    # النموذج يحتاج features معينة، لذلك سنستخدم التصنيف الذكي بناءً على اللوج
                    
                    # للآن، سنستخدم تصنيف ذكي بناءً على المحتوى
                    prediction, confidence, attack_type = self._intelligent_classification(log_data, features)
                    
                except Exception as model_error:
                    logger.warning(f"⚠️ خطأ في استخدام النموذج المتقدم: {model_error}")
                    # fallback للتصنيف البسيط
                    prediction, confidence = self._simple_classification(features)
                    attack_type = 'general_threat' if prediction == 1 else 'normal'
            else:
                # استخدام التصنيف البسيط إذا لم يكن النموذج محملاً
                prediction, confidence = self._simple_classification(features)
                attack_type = 'general_threat' if prediction == 1 else 'normal'
            
            # تحديد مستوى المخاطر
            if prediction == 1:
                if confidence >= 0.8:
                    risk_level = 'critical'
                elif confidence >= 0.6:
                    risk_level = 'high'
                else:
                    risk_level = 'medium'
            else:
                risk_level = 'low'
            
            # تحديد الإجراء المقترح للبلوك
            blocking_action = self.get_blocking_action(risk_level, confidence, attack_type)
            
            return {
                'prediction': int(prediction),
                'confidence': float(confidence),
                'risk_level': risk_level,
                'attack_type': attack_type,
                'blocking_action': blocking_action,
                'features': features,
                'timestamp': datetime.now().isoformat()
            }
            
        except Exception as e:
            logger.error(f"❌ خطأ في التصنيف: {e}")
            return {
                'prediction': 0,
                'confidence': 0.0,
                'risk_level': 'unknown',
                'attack_type': 'unknown',
                'blocking_action': {'action': 'monitor', 'duration': 'ongoing', 'description': 'Error in classification'},
                'error': str(e)
            }
    
    def _intelligent_classification(self, log_data, features):
        """
        تصنيف ذكي بناءً على محتوى اللوج والسياق
        """
        message = log_data.get('message', '').lower()
        log_level = log_data.get('log_level', '').upper()
        
        # نقاط المخاطر
        risk_score = 0.0
        attack_type = 'general_threat'
        attack_confidence = 0.0
        
        # تحليل مستوى اللوج - تم تقليل النقاط لتجنب التصنيف المفرط
        if log_level == 'CRITICAL':
            risk_score += 0.3
        elif log_level == 'ERROR':
            risk_score += 0.2
        elif log_level == 'WARNING':
            risk_score += 0.1
        elif log_level == 'INFO':
            risk_score += 0.05
        
        # تحليل أنواع الهجمات المختلفة
        attack_patterns = {
            'sql_injection': {
                'keywords': ['sql', 'injection', 'union', 'select', 'drop', 'insert', 'update', 'delete', 'or 1=1', "' or", '" or', '--', '/*', '*/', 'xp_', 'sp_', 'exec', 'execute', 'waitfor', 'delay'],
                'score': 0.5,
                'confidence_boost': 0.4
            },
            'brute_force': {
                'keywords': ['brute', 'force', 'multiple', 'failed', 'login', 'attempts', 'password', 'عدة محاولات', 'repeated', 'consecutive', 'rapid', 'suspicious login'],
                'score': 0.4,
                'confidence_boost': 0.3
            },
            'malware': {
                'keywords': ['malware', 'virus', 'trojan', 'worm', 'ransomware', 'infected', 'malicious', 'فيروس', 'backdoor', 'rootkit', 'keylogger', 'spyware'],
                'score': 0.5,
                'confidence_boost': 0.4
            },
            'phishing': {
                'keywords': ['phishing', 'suspicious', 'email', 'link', 'credential', 'harvest', 'احتيال', 'fake', 'spoof', 'impersonation', 'social engineering'],
                'score': 0.35,
                'confidence_boost': 0.25
            },
            'ddos': {
                'keywords': ['ddos', 'flood', 'overwhelm', 'traffic', 'bandwidth', 'denial', 'service', 'distributed', 'attack', 'botnet', 'amplification'],
                'score': 0.45,
                'confidence_boost': 0.35
            },
            'xss': {
                'keywords': ['xss', 'script', 'javascript', 'cross-site', '<script>', 'alert(', 'document.', 'onclick', 'onload', 'onerror', 'innerHTML', 'eval('],
                'score': 0.4,
                'confidence_boost': 0.3
            },
            'csrf': {
                'keywords': ['csrf', 'cross-site', 'request', 'forgery', 'token', 'session', 'state', 'referer', 'origin'],
                'score': 0.35,
                'confidence_boost': 0.25
            },
            'privilege_escalation': {
                'keywords': ['privilege', 'escalation', 'admin', 'root', 'sudo', 'unauthorized', 'elevation', 'suid', 'setuid', 'kernel', 'exploit'],
                'score': 0.45,
                'confidence_boost': 0.35
            },
            'command_injection': {
                'keywords': ['command', 'injection', 'shell', 'cmd', 'exec', 'system', 'popen', 'backtick', 'pipe', 'redirect', ';', '|', '&', '&&', '||', 'cat /', 'ls -', 'rm -', 'chmod', 'chown', 'wget', 'curl', 'nc ', 'netcat'],
                'score': 0.4,
                'confidence_boost': 0.3
            },
            'path_traversal': {
                'keywords': ['path', 'traversal', 'directory', 'traversal', '../', '..\\', 'etc/passwd', 'windows/system32', 'boot.ini', 'win.ini'],
                'score': 0.4,
                'confidence_boost': 0.3
            },
            'buffer_overflow': {
                'keywords': ['buffer', 'overflow', 'stack', 'smash', 'segmentation', 'fault', 'core', 'dump', 'exploit', 'payload'],
                'score': 0.45,
                'confidence_boost': 0.35
            }
        }
        
        # فحص أنماط الهجمات
        max_attack_score = 0
        detected_attack_type = 'general_threat'
        attack_confidence = 0
        
        # كلمات تشير إلى أنشطة عادية (تقلل من احتمالية الهجوم)
        normal_activity_keywords = [
            'successfully', 'successful', 'completed', 'finished', 'normal', 'regular',
            'authorized', 'legitimate', 'valid', 'approved', 'confirmed', 'verified',
            'user login', 'user logout', 'session started', 'session ended',
            'connection established', 'connection closed', 'data saved', 'data loaded',
            'logged in', 'logged out', 'authenticated', 'access granted'
        ]
        
        # استثناءات خاصة - إذا كانت الرسالة تحتوي على "detected" فهي تنبيه وليس هجوم فعلي
        if 'detected' in message and any(word in message for word in ['suspicious', 'sql', 'query', 'attempt']):
            # هذه رسالة تنبيه من النظام، وليس هجوم فعلي
            risk_score += 0.3  # نقاط أقل لأنها تنبيه وليس هجوم
            detected_attack_type = 'security_alert'
        
        # أنماط تشير إلى أنشطة عادية (أكثر تحديداً)
        normal_activity_patterns = [
            'user successfully logged in',
            'user logged in successfully',
            'successful login',
            'authentication successful',
            'session established',
            'connection successful'
        ]
        
        # استثناءات محددة - إذا كانت الرسالة تحتوي على هذه الأنماط، لا تعتبر هجوماً
        normal_exceptions = [
            'logged in to',
            'logged into',
            'successfully logged',
            'user logged',
            'authentication successful',
            'login successful'
        ]
        
        is_normal_activity = any(keyword in message.lower() for keyword in normal_activity_keywords)
        is_normal_pattern = any(pattern in message.lower() for pattern in normal_activity_patterns)
        is_normal_exception = any(exception in message.lower() for exception in normal_exceptions)
        
        for attack_name, attack_info in attack_patterns.items():
            attack_score = 0
            keyword_matches = 0
            for keyword in attack_info['keywords']:
                if keyword.lower() in message.lower():
                    attack_score += attack_info['score'] / len(attack_info['keywords'])
                    keyword_matches += 1
            
            # زيادة النقاط إذا تم العثور على عدة كلمات مفتاحية
            if keyword_matches > 1:
                attack_score *= 1.5
            
            # تقليل النقاط إذا كانت الرسالة تشير إلى نشاط عادي
            if is_normal_activity and keyword_matches < 3:
                attack_score *= 0.1  # تقليل أكبر للنشاط العادي
            
            # تقليل أكبر إذا كان النمط يشير إلى نشاط عادي
            if is_normal_pattern:
                attack_score *= 0.05  # تقليل كبير جداً للأنماط العادية
            
            # إلغاء التصنيف تماماً إذا كان استثناء عادي
            if is_normal_exception:
                attack_score = 0  # إلغاء كامل للاستثناءات العادية
            
            if attack_score > max_attack_score:
                max_attack_score = attack_score
                detected_attack_type = attack_name
                attack_confidence = attack_info['confidence_boost']
        
        risk_score += max_attack_score
        
        # ترجمة أسماء الهجمات إلى أسماء أكثر وضوحاً
        attack_type_translations = {
            'sql_injection': 'SQL Injection',
            'brute_force': 'Brute Force Attack',
            'malware': 'Malware Detection',
            'phishing': 'Phishing Attempt',
            'ddos': 'DDoS Attack',
            'xss': 'Cross-Site Scripting (XSS)',
            'csrf': 'Cross-Site Request Forgery (CSRF)',
            'privilege_escalation': 'Privilege Escalation',
            'command_injection': 'Command Injection',
            'path_traversal': 'Path Traversal',
            'buffer_overflow': 'Buffer Overflow',
            'suspicious_activity': 'Suspicious Activity',
            'general_threat': 'General Threat'
        }
        
        attack_type = attack_type_translations.get(detected_attack_type, detected_attack_type.title())
        
        # كلمات مفتاحية عامة عالية المخاطر - تم توسيع القائمة
        general_high_risk = [
            'attack', 'هجوم', 'exploit', 'hack', 'breach', 'تسريب',
            'unauthorized', 'غير مصرح', 'intrusion', 'اختراق',
            'suspicious', 'مشبوه', 'fraud', 'احتيال', 'malicious', 'خبيث',
            'threat', 'تهديد', 'danger', 'خطر', 'vulnerability', 'ثغرة',
            'injection', 'حقن', 'injection', 'bypass', 'تجاوز', 'override',
            'privilege', 'صلاحية', 'escalation', 'تصعيد', 'root', 'admin',
            'password', 'كلمة مرور', 'credential', 'بيانات اعتماد', 'token', 'رمز',
            'session', 'جلسة', 'cookie', 'cookies', 'steal', 'سرقة',
            'inject', 'حقن', 'payload', 'حمل', 'shell', 'قشرة',
            'backdoor', 'باب خلفي', 'trojan', 'حصان طروادة', 'worm', 'دودة',
            'virus', 'فيروس', 'malware', 'برنامج ضار', 'ransomware', 'فدية'
        ]
        
        # كلمات مفتاحية متوسطة المخاطر - تم توسيع القائمة
        medium_risk_keywords = [
            'blocked', 'محظور', 'denied', 'مرفوض', 'rejected', 'مرفوض',
            'timeout', 'انتهت المهلة', 'retry', 'إعادة محاولة', 'attempt', 'محاولة',
            'unusual', 'غير عادي', 'anomaly', 'شذوذ', 'error', 'warning',
            'failed', 'فشل', 'failure', 'إخفاق', 'abort', 'إلغاء',
            'invalid', 'غير صالح', 'invalid', 'incorrect', 'خطأ', 'wrong',
            'access', 'وصول', 'permission', 'إذن', 'authorization', 'تفويض',
            'login', 'دخول', 'logout', 'خروج', 'session', 'جلسة',
            'connection', 'اتصال', 'disconnect', 'قطع الاتصال', 'network', 'شبكة',
            'port', 'منفذ', 'scan', 'مسح', 'probe', 'استكشاف',
            'monitor', 'مراقبة', 'detect', 'كشف', 'alert', 'تنبيه'
        ]
        
        # فحص الكلمات المفتاحية العامة - تم تقليل النقاط لتجنب التصنيف المفرط
        for keyword in general_high_risk:
            if keyword in message:
                risk_score += 0.2  # تقليل من 0.4 إلى 0.2
                # إذا لم يتم كشف نوع هجوم محدد، استخدم نوع عام بناءً على الكلمات المفتاحية
                if detected_attack_type == 'general_threat':
                    if any(kw in message for kw in ['sql', 'injection', 'union', 'select']):
                        detected_attack_type = 'sql_injection'
                    elif any(kw in message for kw in ['brute', 'force', 'multiple', 'failed', 'login']):
                        detected_attack_type = 'brute_force'
                    elif any(kw in message for kw in ['malware', 'virus', 'trojan', 'worm']):
                        detected_attack_type = 'malware'
                    elif any(kw in message for kw in ['phishing', 'suspicious', 'email', 'link']):
                        detected_attack_type = 'phishing'
                    elif any(kw in message for kw in ['ddos', 'flood', 'overwhelm', 'traffic']):
                        detected_attack_type = 'ddos'
                    elif any(kw in message for kw in ['xss', 'script', 'javascript', 'cross-site']):
                        detected_attack_type = 'xss'
                    elif any(kw in message for kw in ['csrf', 'cross-site', 'request', 'forgery']):
                        detected_attack_type = 'csrf'
                    elif any(kw in message for kw in ['privilege', 'escalation', 'admin', 'root', 'sudo']):
                        detected_attack_type = 'privilege_escalation'
                    else:
                        detected_attack_type = 'suspicious_activity'
                
        for keyword in medium_risk_keywords:
            if keyword in message:
                risk_score += 0.1  # تقليل من 0.2 إلى 0.1
        
        # تحليل IP المصدر
        source_ip = log_data.get('source_ip', '')
        if source_ip:
            # IPs خارجية (افتراض أن 192.168.x.x و 10.x.x.x داخلية)
            if not (source_ip.startswith('192.168.') or source_ip.startswith('10.') or source_ip.startswith('172.')):
                risk_score += 0.15
        
        # تحليل النظام
        if features.get('is_critical_system'):
            risk_score += 0.1
        
        # تحليل عدد الكلمات والطول
        if features.get('message_length', 0) > 200:  # رسائل طويلة قد تكون مشبوهة
            risk_score += 0.05
        
        # تحليل الخصائص الإضافية
        if features.get('has_special_chars'):  # أحرف خاصة قد تشير لهجمات
            risk_score += 0.15
        
        if features.get('has_numbers') and features.get('has_uppercase'):  # مزيج من أرقام وحروف كبيرة
            risk_score += 0.1
        
        if features.get('word_count', 0) > 20:  # رسائل طويلة جداً
            risk_score += 0.05
        
        # حساب الثقة النهائية
        final_confidence = min(0.95, max(0.1, risk_score + attack_confidence))
        
        # تحديد التصنيف - تم زيادة العتبات لتجنب التصنيف المفرط
        if risk_score >= 0.7:
            return 1, final_confidence, attack_type  # تهديد عالي
        elif risk_score >= 0.5:
            return 1, min(0.8, final_confidence), attack_type   # تهديد متوسط
        elif risk_score >= 0.3:
            return 1, min(0.6, final_confidence), attack_type   # تهديد منخفض
        else:
            return 0, max(0.1, 1.0 - risk_score), 'normal'   # عادي
    
    def get_blocking_action(self, risk_level, confidence, attack_type):
        """
        تحديد الإجراء المناسب للبلوك
        """
        if risk_level == 'critical' and confidence >= 0.8:
            return {
                'action': 'immediate_block',
                'duration': 'permanent',
                'description': 'Immediate permanent block due to critical threat'
            }
        elif risk_level == 'high' and confidence >= 0.7:
            return {
                'action': 'temporary_block',
                'duration': '24_hours',
                'description': 'Temporary block for 24 hours due to high threat'
            }
        elif risk_level == 'medium' and confidence >= 0.6:
            return {
                'action': 'rate_limit',
                'duration': '1_hour',
                'description': 'Rate limiting applied for 1 hour'
            }
        else:
            return {
                'action': 'monitor',
                'duration': 'ongoing',
                'description': 'Continue monitoring activity'
            }
    
    def _simple_classification(self, features):
        """
        تصنيف بسيط بناءً على الخصائص المستخرجة - تم تحسينه
        """
        if features['has_attack_keywords']:
            return 1, 0.9
        elif features['has_error'] and features.get('is_critical_system'):
            return 1, 0.75
        elif features['has_warning']:
            return 1, 0.65
        elif features['has_error']:
            return 1, 0.6
        elif features['has_login'] and features['has_error']:
            return 1, 0.6
        else:
            # بنشاط عادي: استخدم ثقة منخفضة بدلاً من 0.8 حتى لا تظهر 80% دائماً
            # اجعلها متناسبة قليلاً مع طول الرسالة وعدد الكلمات
            msg_len = features.get('message_length', 0)
            word_cnt = features.get('word_count', 0)
            baseline = 0.25
            length_adj = min(0.1, (msg_len / 5000.0))
            words_adj = min(0.05, (word_cnt / 500.0))
            confidence = max(0.15, min(0.4, baseline + length_adj + words_adj))
            return 0, confidence
    
    def get_model_info(self):
        """
        معلومات عن النموذج
        """
        return {
            'model_loaded': self.model is not None,
            'model_path': self.model_path,
            'model_type': 'UNSW-NB15 RandomForest Classifier',
            'description': 'نموذج للكشف عن الهجمات السيبرانية',
            'text_model_loaded': self.text_model is not None,
            'text_model_expected_path': os.path.join('ai_model', 'multinomial_web_lr.joblib')
        }

# إنشاء instance للاستخدام
classifier = CyberSecurityClassifier()

# -------------------- HTTP Event Classification Pipeline (Schema-based) --------------------
def _quick_whitelist_check(event):
    try:
        ip = str(event.get('ip') or '')
        ua = str((event.get('headers') or {}).get('User-Agent') or '')
        wl = set(event.get('config', {}).get('whitelist') or [])
        if ip in wl:
            return True
        for entry in wl:
            if entry and entry.lower() in ua.lower():
                return True
        return False
    except Exception:
        return False

def _merge_text(event):
    headers = event.get('headers') or {}
    user_agent = headers.get('User-Agent') or ''
    referer = headers.get('Referer') or ''
    origin = headers.get('Origin') or ''
    body = event.get('body') or ''
    if isinstance(body, (dict, list)):
        try:
            body = str(body)
        except Exception:
            body = ''
    body = str(body)[:2000]
    path = event.get('path') or ''
    method = event.get('method') or ''
    merged = f"{path} {method} {user_agent} {referer} {origin} {body}"
    return merged

def _heuristics(event, merged_text):
    text = (merged_text or '').lower()
    heur_score = 0.0
    matched = []
    attack_type = 'None'

    def has_any(patterns):
        return any(p in text for p in patterns)

    # SQLi
    if has_any(['union select', ' or 1=1', 'select ', ' from ', "--", ';--', '/*!', 'sleep(', 'concat(', 'information_schema']):
        heur_score += 0.45
        matched.append('SQLi_pattern')
        attack_type = 'SQLi'

    # XSS
    if has_any(['<script', 'onload=', 'onclick=', 'onerror=', 'javascript:', 'document.cookie', 'innerhtml=']):
        heur_score += 0.4
        matched.append('XSS_pattern')
        attack_type = 'XSS' if attack_type == 'None' else attack_type

    # RCE/Command
    if has_any(['; ls', ' cat ', ' system(', ' exec(', ' popen(', 'curl http', 'wget http']):
        heur_score += 0.45
        matched.append('RCE_pattern')
        attack_type = 'RCE' if attack_type == 'None' else attack_type

    # LFI/RFI
    if has_any(['../..', 'php://', 'phar://', '/etc/passwd']):
        heur_score += 0.45
        matched.append('LFI_pattern')
        attack_type = 'LFI' if attack_type == 'None' else attack_type

    # File upload abuse
    body = (event.get('body') or '')
    body_str = body if isinstance(body, str) else str(body)
    filename = ''
    params = event.get('params') or {}
    query = event.get('query') or {}
    for src in (params, query, headers if (headers := event.get('headers')) else {}):
        try:
            for k, v in (src or {}).items():
                vs = str(v).lower()
                if any(vs.endswith(ext) for ext in ['.php', '.phtml', '.exe', '.jsp']):
                    filename = vs
        except Exception:
            pass
    if ('PK\x03\x04' in body_str) or filename:
        heur_score += 0.35
        matched.append('FileUpload_pattern')
        attack_type = 'FileUpload' if attack_type == 'None' else attack_type

    # Brute-force
    rh = event.get('recent_history') or {}
    route = (event.get('path') or '').lower()
    is_auth_route = any(x in route for x in ['/login', '/signin', '/auth'])
    if (rh.get('failed_logins_1h', 0) > 10) or (rh.get('requests_from_ip_1m', 0) > 200 and is_auth_route):
        heur_score += 0.5
        matched.append('high_request_or_failed_logins')
        attack_type = 'BruteForce' if attack_type == 'None' else attack_type

    heur_score = max(0.0, min(1.0, heur_score))
    if attack_type == 'None' and matched:
        attack_type = 'Other'
    return heur_score, matched, attack_type

def _model_infer(event, merged_text):
    try:
        # Use text model if available, else fallback to simple heursitic-based estimation
        if classifier and classifier.text_model and classifier.text_model.get('pipeline') is not None:
            res = classifier.classify_text_message(merged_text)
            score = float(res.get('confidence') or 0.5)
            # normalize to [0,1]
            return max(0.0, min(1.0, score))
        else:
            # lightweight estimate based on presence of suspicious markers
            baseline = 0.2
            suspicious_tokens = ['union select', ' or 1=1', '<script', 'system(', '../', 'php://', '/etc/passwd', 'wget http', 'curl http']
            boost = 0.0
            text = (merged_text or '').lower()
            for tok in suspicious_tokens:
                if tok in text:
                    boost += 0.15
            return max(0.0, min(1.0, baseline + boost))
    except Exception:
        return 0.5

def _clamp(v):
    return max(0.0, min(1.0, float(v)))

def _mask_pii(text):
    try:
        import re
        s = str(text or '')
        # mask credit cards (simple)
        s = re.sub(r"\b(?:\d[ -]?){13,19}\b", "[CCN_MASKED]", s)
        # mask passwords
        s = re.sub(r"(password|passwd|pwd)\s*[:=]\s*[^&\s]+", r"\1=[MASKED]", s, flags=re.I)
        return s[:2000]
    except Exception:
        return str(text)[:2000]

def _choose_action(final_score, label, event, matched):
    rh = event.get('recent_history') or {}
    ratey = rh.get('requests_from_ip_1m', 0)
    sensitivity = (event.get('route_sensitivity') or 'low').lower()
    auto_apply = bool(event.get('config', {}).get('auto_apply', False))
    max_auto = float(event.get('config', {}).get('max_auto_block_threshold', 0.95) or 0.95)

    if label == 'malicious':
        if auto_apply and final_score >= max_auto:
            return 'block_temporary_auto'
        if sensitivity == 'high' and 0.6 <= final_score < 0.95:
            return 'challenge_and_alert'
        return 'challenge_and_alert'
    if label == 'suspicious':
        if ratey > 200:
            return 'rate_limit'
        return 'challenge'
    return 'log_only'

def _build_payloads(action, event):
    ip = event.get('ip')
    waf = event.get('config', {}).get('waf_api') or {}
    provider = (waf.get('type') or 'cloudflare').lower()
    note = f"auto-rule for {ip}"
    ttl = 3600
    remediation_payload = {}
    rollback_payload = {}

    if action in ('block_temporary', 'block_temporary_auto', 'add_waf_rule', 'challenge_and_alert'):
        if provider == 'cloudflare':
            remediation_payload = {
                'method': 'POST',
                'url': f"{waf.get('api_base', 'https://api.cloudflare.com/client/v4')}/zones/{waf.get('zone_id')}/firewall/access_rules/rules",
                'headers': {
                    'Authorization': f"Bearer {waf.get('api_key', '')}",
                    'Content-Type': 'application/json'
                },
                'json': {
                    'mode': 'block' if action != 'challenge' else 'challenge',
                    'configuration': {'target': 'ip', 'value': ip},
                    'notes': note,
                    'ttl_seconds': ttl
                }
            }
            rollback_payload = {
                'method': 'DELETE',
                'url': f"{waf.get('api_base', 'https://api.cloudflare.com/client/v4')}/zones/{waf.get('zone_id')}/firewall/access_rules/rules/{{rule_id}}",
                'headers': {
                    'Authorization': f"Bearer {waf.get('api_key', '')}",
                    'Content-Type': 'application/json'
                }
            }
        else:
            remediation_payload = {'provider': provider, 'action': action, 'ip': ip, 'ttl_seconds': ttl}
            rollback_payload = {'provider': provider, 'delete_rule_for_ip': ip}
    elif action == 'challenge':
        remediation_payload = {'captcha': True, 'provider': provider, 'ttl_seconds': ttl}
        rollback_payload = {'captcha': False}
    elif action == 'rate_limit':
        remediation_payload = {
            'headers': {'Retry-After': '60'},
            'waf_rate_limit': {
                'method': 'POST',
                'url': f"{waf.get('api_base', 'https://api.cloudflare.com/client/v4')}/zones/{waf.get('zone_id')}/rate_limits",
                'headers': {
                    'Authorization': f"Bearer {waf.get('api_key', '')}",
                    'Content-Type': 'application/json'
                },
                'json': {
                    'threshold': 200,
                    'period': 60,
                    'action': {'mode': 'simulate'},
                    'match': {'request': {'methods': ['GET','POST'], 'schemes': ['HTTP','HTTPS']}}
                }
            }
        }
        rollback_payload = {'rate_limit_rule_delete': True}
    else:
        remediation_payload = {}
        rollback_payload = {}

    return remediation_payload, rollback_payload

def classify_event(event):
    try:
        # 1) whitelist
        if _quick_whitelist_check(event):
            return {
                'event_id': event.get('event_id'),
                'final_score': 0.0,
                'model_score': 0.0,
                'heuristics_score': 0.0,
                'label': 'benign',
                'attack_type': 'None',
                'heuristics_matched': [],
                'explanation_ar': 'العنوان أو المتصفح في القائمة البيضاء — تم اعتباره سليم.',
                'recommended_action': 'log_only',
                'remediation_payload': {},
                'rollback_payload': {},
                'audit_record': {
                    'raw_event': {k: (v if k != 'body' else _mask_pii(v)) for k, v in event.items() if k != 'config'},
                    'final_score': 0.0,
                    'heuristics_matched': [],
                    'model_score': 0.0,
                    'label': 'benign',
                    'action': 'log_only',
                    'remediation_payload': {},
                    'operator_id': None,
                    'applied_time': None
                },
                'applied': False,
                'applied_response': None
            }

        # 2) merged text
        merged = _merge_text(event)

        # 3) heuristics
        heur_score, heur_matched, attack_type = _heuristics(event, merged)

        # 4) model inference and combine
        model_score = _model_infer(event, merged)
        final_score = _clamp(model_score * 0.7 + heur_score * 0.3)

        # 5) label
        if final_score >= 0.85:
            label = 'malicious'
        elif final_score >= 0.5:
            label = 'suspicious'
        else:
            label = 'benign'

        # attack_type normalization
        if label == 'benign':
            attack_norm = 'None'
        else:
            attack_norm = attack_type if attack_type in ['SQLi','XSS','RCE','LFI','BruteForce','FileUpload','BusinessLogic','CSRF','Other'] else ('Other' if label != 'benign' else 'None')

        # 6) choose action
        action = _choose_action(final_score, label, event, heur_matched)

        # 7) payloads
        remediation_payload, rollback_payload = _build_payloads(action, event)

        explanation = 'تم رصد مؤشرات هجوم عبر الأنماط والـML؛ تم تطبيق إجراء تحفظي.' if label != 'benign' else 'لا توجد مؤشرات هجوم واضحة؛ سيتم الاكتفاء بالتسجيل.'

        # 8) audit record
        raw_event = dict(event)
        if 'body' in raw_event:
            raw_event['body'] = _mask_pii(raw_event['body'])
        if 'config' in raw_event:
            raw_event['config'] = '[REDACTED]'

        audit_record = {
            'raw_event': raw_event,
            'final_score': final_score,
            'heuristics_matched': heur_matched,
            'model_score': model_score,
            'label': label,
            'action': action,
            'remediation_payload': remediation_payload,
            'operator_id': None,
            'applied_time': None
        }

        applied = False
        applied_resp = None
        # 9) simulate auto apply
        if event.get('config', {}).get('auto_apply') and action.endswith('_auto'):
            # Here we would call provider API; keep as dry-run
            applied = True
            applied_resp = {'status': 'simulated', 'provider': (event.get('config', {}).get('waf_api') or {}).get('type', 'cloudflare')}
            audit_record['applied_time'] = datetime.now().isoformat()

        # 10) output schema
        return {
            'event_id': event.get('event_id'),
            'final_score': float(final_score),
            'model_score': float(model_score),
            'heuristics_score': float(heur_score),
            'label': label,
            'attack_type': attack_norm,
            'heuristics_matched': heur_matched,
            'explanation_ar': explanation,
            'recommended_action': 'challenge' if action == 'challenge_and_alert' else action if action != 'add_waf_rule' else 'add_waf_rule',
            'remediation_payload': remediation_payload,
            'rollback_payload': rollback_payload,
            'audit_record': audit_record,
            'applied': applied,
            'applied_response': applied_resp
        }
    except Exception as e:
        logger.error(f"classification error: {e}")
        return {
            'event_id': event.get('event_id'),
            'final_score': 0.5,
            'model_score': 0.5,
            'heuristics_score': 0.0,
            'label': 'suspicious',
            'attack_type': 'Other',
            'heuristics_matched': [],
            'explanation_ar': 'حدث خطأ داخلي أثناء التصنيف، تم التحفظ.',
            'recommended_action': 'challenge',
            'remediation_payload': {},
            'rollback_payload': {},
            'audit_record': {'error': str(e)},
            'applied': False,
            'applied_response': None
        }
