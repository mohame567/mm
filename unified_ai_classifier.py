#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Unified AI Classifier
Uses only models and datasets from ai_model folder
"""

import joblib
import pandas as pd
import numpy as np
from datetime import datetime
import logging
import os
import re
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score
import warnings
warnings.filterwarnings('ignore')

# إعداد الـ logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class UnifiedAIClassifier:
    """
    كلاس موحد للتصنيف باستخدام النماذج والبيانات من مجلد ai_model
    """
    
    def __init__(self, ai_model_dir="ai_model"):
        """
        تهيئة المصنف الموحد
        """
        self.ai_model_dir = ai_model_dir
        self.text_model = None
        self.network_model = None
        self.text_model_path = os.path.join(ai_model_dir, "multinomial_web_lr.joblib")
        self.network_model_path = os.path.join(ai_model_dir, "unsw_pipeline_rf.joblib")
        
        # تحميل النماذج الموجودة
        self.load_models()
        
        # تدريب نموذج الشبكة إذا لم يكن موجوداً
        if not self.network_model:
            self.train_network_model()
    
    def load_models(self):
        """
        تحميل النماذج المتاحة
        """
        # تحميل نموذج النصوص
        if os.path.exists(self.text_model_path):
            try:
                self.text_model = joblib.load(self.text_model_path)
                logger.info("✅ تم تحميل نموذج النصوص بنجاح")
            except Exception as e:
                logger.error(f"❌ خطأ في تحميل نموذج النصوص: {e}")
        
        # تحميل نموذج الشبكة
        if os.path.exists(self.network_model_path):
            try:
                self.network_model = joblib.load(self.network_model_path)
                logger.info("✅ تم تحميل نموذج الشبكة بنجاح")
            except Exception as e:
                logger.error(f"❌ خطأ في تحميل نموذج الشبكة: {e}")
    
    def train_network_model(self):
        """
        تدريب نموذج الشبكة من بيانات UNSW-NB15
        """
        try:
            dataset_path = os.path.join(self.ai_model_dir, "datasets", "UNSW_NB15_training-set.csv")
            
            if not os.path.exists(dataset_path):
                logger.error(f"❌ ملف البيانات غير موجود: {dataset_path}")
                return False
            
            logger.info("🔄 بدء تدريب نموذج الشبكة من بيانات UNSW-NB15...")
            
            # قراءة البيانات
            df = pd.read_csv(dataset_path)
            logger.info(f"📊 تم تحميل {len(df)} عينة من البيانات")
            
            # تحديد الأعمدة المطلوبة (بدون id, attack_cat, label)
            feature_columns = [
                'dur', 'proto', 'service', 'state', 'spkts', 'dpkts', 'sbytes', 'dbytes', 'rate',
                'sttl', 'dttl', 'sload', 'dload', 'sloss', 'dloss', 'sinpkt', 'dinpkt', 'sjit', 'djit',
                'swin', 'stcpb', 'dtcpb', 'dwin', 'tcprtt', 'synack', 'ackdat', 'smean', 'dmean',
                'trans_depth', 'response_body_len', 'ct_srv_src', 'ct_state_ttl', 'ct_dst_ltm',
                'ct_src_dport_ltm', 'ct_dst_sport_ltm', 'ct_dst_src_ltm', 'is_ftp_login', 'ct_ftp_cmd',
                'ct_flw_http_mthd', 'ct_src_ltm', 'ct_srv_dst', 'is_sm_ips_ports'
            ]
            
            # تحضير البيانات
            X = df[feature_columns].copy()
            y = df['label'].copy()
            
            # معالجة البيانات النصية
            categorical_columns = ['proto', 'service', 'state']
            for col in categorical_columns:
                if col in X.columns:
                    X[col] = X[col].astype(str)
                    # تحويل النصوص إلى أرقام
                    X[col] = pd.Categorical(X[col]).codes
            
            # تقسيم البيانات
            X_train, X_test, y_train, y_test = train_test_split(
                X, y, test_size=0.2, random_state=42, stratify=y
            )
            
            # تدريب النموذج
            self.network_model = RandomForestClassifier(
                n_estimators=100,
                random_state=42,
                n_jobs=-1
            )
            
            self.network_model.fit(X_train, y_train)
            
            # تقييم النموذج
            y_pred = self.network_model.predict(X_test)
            accuracy = accuracy_score(y_test, y_pred)
            
            logger.info(f"✅ تم تدريب النموذج بنجاح - دقة: {accuracy:.3f}")
            
            # حفظ النموذج
            joblib.dump(self.network_model, self.network_model_path)
            logger.info(f"💾 تم حفظ النموذج في: {self.network_model_path}")
            
            return True
            
        except Exception as e:
            logger.error(f"❌ خطأ في تدريب النموذج: {e}")
            return False
    
    def extract_network_features(self, log_data):
        """
        استخراج خصائص الشبكة من رسالة اللوج
        """
        message = log_data.get('message', '').lower()
        source_ip = log_data.get('source_ip', '192.168.1.100')
        
        # إنشاء features افتراضية بناءً على UNSW-NB15
        features = {}
        
        # 1. Duration (مدة الاتصال)
        features['dur'] = self._extract_duration(message)
        
        # 2. Protocol (البروتوكول)
        features['proto'] = self._extract_protocol(message)
        
        # 3. Service (الخدمة)
        features['service'] = self._extract_service(message)
        
        # 4. State (حالة الاتصال)
        features['state'] = self._extract_state(message)
        
        # 5. Packet counts (عدد الحزم)
        features['spkts'] = self._extract_source_packets(message)
        features['dpkts'] = self._extract_dest_packets(message)
        
        # 6. Bytes (عدد البايتات)
        features['sbytes'] = self._extract_source_bytes(message)
        features['dbytes'] = self._extract_dest_bytes(message)
        
        # 7. Rate (معدل البيانات)
        features['rate'] = self._extract_rate(message)
        
        # 8. TTL values
        features['sttl'] = self._extract_source_ttl(message)
        features['dttl'] = self._extract_dest_ttl(message)
        
        # 9. Loss values
        features['sloss'] = self._extract_source_loss(message)
        features['dloss'] = self._extract_dest_loss(message)
        
        # 10. Inter-packet times
        features['sinpkt'] = self._extract_source_inter_pkt_time(message)
        features['dinpkt'] = self._extract_dest_inter_pkt_time(message)
        
        # 11. Jitter
        features['sjit'] = self._extract_source_jitter(message)
        features['djit'] = self._extract_dest_jitter(message)
        
        # 12. Window sizes
        features['swin'] = self._extract_source_window(message)
        features['dwin'] = self._extract_dest_window(message)
        
        # 13. TCP base sequence numbers
        features['stcpb'] = self._extract_source_tcp_base(message)
        features['dtcpb'] = self._extract_dest_tcp_base(message)
        
        # 14. TCP RTT
        features['tcprtt'] = self._extract_tcp_rtt(message)
        
        # 15. SYN-ACK time
        features['synack'] = self._extract_syn_ack_time(message)
        
        # 16. ACK data time
        features['ackdat'] = self._extract_ack_data_time(message)
        
        # 17. Additional features
        features['sload'] = self._extract_source_load(message)
        features['dload'] = self._extract_dest_load(message)
        features['smean'] = self._extract_source_mean(message)
        features['dmean'] = self._extract_dest_mean(message)
        features['trans_depth'] = self._extract_trans_depth(message)
        features['response_body_len'] = self._extract_response_body_len(message)
        
        # 18. Connection features
        features['is_sm_ips_ports'] = self._extract_sm_ips_ports(message)
        features['ct_state_ttl'] = self._extract_ct_state_ttl(message)
        features['ct_flw_http_mthd'] = self._extract_ct_flw_http_mthd(message)
        features['is_ftp_login'] = self._extract_is_ftp_login(message)
        features['ct_ftp_cmd'] = self._extract_ct_ftp_cmd(message)
        features['ct_srv_src'] = self._extract_ct_srv_src(message)
        features['ct_srv_dst'] = self._extract_ct_srv_dst(message)
        features['ct_dst_ltm'] = self._extract_ct_dst_ltm(message)
        features['ct_src_ltm'] = self._extract_ct_src_ltm(message)
        features['ct_src_dport_ltm'] = self._extract_ct_src_dport_ltm(message)
        features['ct_dst_sport_ltm'] = self._extract_ct_dst_sport_ltm(message)
        features['ct_dst_src_ltm'] = self._extract_ct_dst_src_ltm(message)
        
        return features
    
    def _extract_duration(self, message):
        """استخراج مدة الاتصال"""
        time_patterns = [
            r'(\d+\.?\d*)\s*(?:seconds?|sec|s)',
            r'(\d+\.?\d*)\s*(?:minutes?|min|m)',
            r'(\d+\.?\d*)\s*(?:hours?|hr|h)',
            r'duration[:\s]+(\d+\.?\d*)',
            r'time[:\s]+(\d+\.?\d*)'
        ]
        
        for pattern in time_patterns:
            match = re.search(pattern, message)
            if match:
                value = float(match.group(1))
                if 'min' in pattern or 'm)' in pattern:
                    value *= 60
                elif 'hour' in pattern or 'hr' in pattern or 'h)' in pattern:
                    value *= 3600
                return min(value, 1000)
        
        # قيم افتراضية بناءً على نوع الرسالة
        if any(word in message for word in ['login', 'auth', 'session']):
            return np.random.uniform(0.1, 2.0)
        elif any(word in message for word in ['query', 'database', 'sql']):
            return np.random.uniform(0.05, 1.0)
        elif any(word in message for word in ['upload', 'download', 'file']):
            return np.random.uniform(1.0, 10.0)
        else:
            return np.random.uniform(0.1, 5.0)
    
    def _extract_protocol(self, message):
        """استخراج البروتوكول"""
        if 'tcp' in message:
            return 'tcp'
        elif 'udp' in message:
            return 'udp'
        elif 'icmp' in message:
            return 'icmp'
        elif 'http' in message or 'web' in message:
            return 'tcp'
        elif 'https' in message:
            return 'tcp'
        else:
            return 'tcp'
    
    def _extract_service(self, message):
        """استخراج الخدمة"""
        if 'http' in message or 'web' in message:
            return 'http'
        elif 'https' in message:
            return 'https'
        elif 'ftp' in message:
            return 'ftp'
        elif 'ssh' in message:
            return 'ssh'
        elif 'smtp' in message or 'email' in message:
            return 'smtp'
        elif 'dns' in message:
            return 'dns'
        elif 'database' in message or 'sql' in message:
            return 'mysql'
        else:
            return '-'
    
    def _extract_state(self, message):
        """استخراج حالة الاتصال"""
        if any(word in message for word in ['established', 'connected', 'success']):
            return 'EST'
        elif any(word in message for word in ['closed', 'disconnect', 'end']):
            return 'FIN'
        elif any(word in message for word in ['timeout', 'expired']):
            return 'RST'
        elif any(word in message for word in ['pending', 'waiting']):
            return 'S0'
        else:
            return 'FIN'
    
    def _extract_source_packets(self, message):
        """عدد الحزم من المصدر"""
        packet_patterns = [
            r'(\d+)\s*(?:packets?|pkts?)',
            r'(\d+)\s*(?:requests?|queries?)',
            r'(\d+)\s*(?:attempts?|tries?)'
        ]
        
        for pattern in packet_patterns:
            match = re.search(pattern, message)
            if match:
                return min(int(match.group(1)), 1000)
        
        if any(word in message for word in ['multiple', 'several', 'many']):
            return np.random.randint(10, 100)
        elif any(word in message for word in ['single', 'one']):
            return 1
        else:
            return np.random.randint(1, 20)
    
    def _extract_dest_packets(self, message):
        """عدد الحزم إلى الوجهة"""
        return max(1, self._extract_source_packets(message) - np.random.randint(0, 5))
    
    def _extract_source_bytes(self, message):
        """عدد البايتات من المصدر"""
        size_patterns = [
            r'(\d+)\s*(?:bytes?|b)',
            r'(\d+)\s*(?:kb|mb|gb)',
            r'size[:\s]+(\d+)',
            r'amount[:\s]+(\d+)'
        ]
        
        for pattern in size_patterns:
            match = re.search(pattern, message)
            if match:
                value = int(match.group(1))
                if 'kb' in pattern:
                    value *= 1024
                elif 'mb' in pattern:
                    value *= 1024 * 1024
                elif 'gb' in pattern:
                    value *= 1024 * 1024 * 1024
                return min(value, 1000000)
        
        if any(word in message for word in ['large', 'big', 'huge']):
            return np.random.randint(10000, 100000)
        elif any(word in message for word in ['small', 'tiny']):
            return np.random.randint(100, 1000)
        else:
            return np.random.randint(1000, 10000)
    
    def _extract_dest_bytes(self, message):
        """عدد البايتات إلى الوجهة"""
        return max(1, self._extract_source_bytes(message) - np.random.randint(0, 1000))
    
    def _extract_rate(self, message):
        """معدل البيانات"""
        if any(word in message for word in ['fast', 'rapid', 'quick']):
            return np.random.uniform(0.8, 1.0)
        elif any(word in message for word in ['slow', 'slowly']):
            return np.random.uniform(0.1, 0.3)
        else:
            return np.random.uniform(0.3, 0.8)
    
    def _extract_source_ttl(self, message):
        """TTL المصدر"""
        return np.random.randint(32, 128)
    
    def _extract_dest_ttl(self, message):
        """TTL الوجهة"""
        return np.random.randint(32, 128)
    
    def _extract_source_loss(self, message):
        """فقدان الحزم من المصدر"""
        if any(word in message for word in ['loss', 'dropped', 'failed']):
            return np.random.randint(1, 10)
        return 0
    
    def _extract_dest_loss(self, message):
        """فقدان الحزم إلى الوجهة"""
        return self._extract_source_loss(message)
    
    def _extract_source_inter_pkt_time(self, message):
        """الوقت بين الحزم من المصدر"""
        return np.random.uniform(0.001, 0.1)
    
    def _extract_dest_inter_pkt_time(self, message):
        """الوقت بين الحزم إلى الوجهة"""
        return np.random.uniform(0.001, 0.1)
    
    def _extract_source_jitter(self, message):
        """تذبذب المصدر"""
        return np.random.uniform(0.001, 0.01)
    
    def _extract_dest_jitter(self, message):
        """تذبذب الوجهة"""
        return np.random.uniform(0.001, 0.01)
    
    def _extract_source_window(self, message):
        """حجم نافذة المصدر"""
        return np.random.randint(1024, 65535)
    
    def _extract_dest_window(self, message):
        """حجم نافذة الوجهة"""
        return np.random.randint(1024, 65535)
    
    def _extract_source_tcp_base(self, message):
        """TCP base sequence من المصدر"""
        return np.random.randint(0, 1000)
    
    def _extract_dest_tcp_base(self, message):
        """TCP base sequence إلى الوجهة"""
        return np.random.randint(0, 1000)
    
    def _extract_tcp_rtt(self, message):
        """TCP RTT"""
        return np.random.uniform(0.001, 0.1)
    
    def _extract_syn_ack_time(self, message):
        """وقت SYN-ACK"""
        return np.random.uniform(0.001, 0.05)
    
    def _extract_ack_data_time(self, message):
        """وقت ACK data"""
        return np.random.uniform(0.001, 0.02)
    
    def _extract_sm_ips_ports(self, message):
        """Same IPs and ports"""
        return 1 if 'same' in message else 0
    
    def _extract_ct_state_ttl(self, message):
        """Connection state TTL"""
        return 1 if any(word in message for word in ['established', 'connected']) else 0
    
    def _extract_ct_flw_http_mthd(self, message):
        """HTTP method flow"""
        return 1 if any(word in message for word in ['get', 'post', 'put', 'delete']) else 0
    
    def _extract_is_ftp_login(self, message):
        """FTP login"""
        return 1 if 'ftp' in message and 'login' in message else 0
    
    def _extract_ct_ftp_cmd(self, message):
        """FTP command"""
        return 1 if 'ftp' in message else 0
    
    def _extract_ct_srv_src(self, message):
        """Service source connections"""
        return np.random.randint(1, 10)
    
    def _extract_ct_srv_dst(self, message):
        """Service destination connections"""
        return np.random.randint(1, 10)
    
    def _extract_ct_dst_ltm(self, message):
        """Destination connections per time"""
        return np.random.randint(1, 5)
    
    def _extract_ct_src_ltm(self, message):
        """Source connections per time"""
        return np.random.randint(1, 5)
    
    def _extract_ct_src_dport_ltm(self, message):
        """Source to destination port connections per time"""
        return np.random.randint(1, 3)
    
    def _extract_ct_dst_sport_ltm(self, message):
        """Destination to source port connections per time"""
        return np.random.randint(1, 3)
    
    def _extract_ct_dst_src_ltm(self, message):
        """Destination to source connections per time"""
        return np.random.randint(1, 3)
    
    def _extract_source_load(self, message):
        """Source load"""
        return np.random.uniform(0.0, 1.0)
    
    def _extract_dest_load(self, message):
        """Destination load"""
        return np.random.uniform(0.0, 1.0)
    
    def _extract_source_mean(self, message):
        """Source mean packet size"""
        return np.random.uniform(100, 1500)
    
    def _extract_dest_mean(self, message):
        """Destination mean packet size"""
        return np.random.uniform(100, 1500)
    
    def _extract_trans_depth(self, message):
        """Transaction depth"""
        return np.random.randint(1, 10)
    
    def _extract_response_body_len(self, message):
        """Response body length"""
        if any(word in message for word in ['large', 'big', 'huge']):
            return np.random.randint(10000, 100000)
        elif any(word in message for word in ['small', 'tiny']):
            return np.random.randint(100, 1000)
        else:
            return np.random.randint(1000, 10000)
    
    def classify_log(self, log_data):
        """
        تصنيف اللوج باستخدام النماذج المتاحة
        """
        try:
            message = log_data.get('message', '')
            system_name = log_data.get('system_name', 'unknown')
            source_ip = log_data.get('source_ip')
            log_level = log_data.get('log_level', 'INFO')
            
            # محاولة استخدام نموذج النصوص أولاً
            text_result = self.classify_text_message(message)
            
            # محاولة استخدام نموذج الشبكة
            network_result = None
            if self.network_model:
                try:
                    network_features = self.extract_network_features(log_data)
                    feature_df = pd.DataFrame([network_features])
                    
                    # معالجة البيانات النصية
                    categorical_columns = ['proto', 'service', 'state']
                    for col in categorical_columns:
                        if col in feature_df.columns:
                            feature_df[col] = pd.Categorical(feature_df[col]).codes
                    
                    # التصنيف
                    prediction = self.network_model.predict(feature_df)[0]
                    prediction_proba = self.network_model.predict_proba(feature_df)[0]
                    confidence = max(prediction_proba)
                    
                    network_result = {
                        'prediction': int(prediction),
                        'confidence': float(confidence),
                        'model_used': 'UNSW-NB15_Network'
                    }
                except Exception as e:
                    logger.warning(f"⚠️ خطأ في نموذج الشبكة: {e}")
            
            # دمج النتائج
            if network_result and network_result['confidence'] > text_result['confidence']:
                # استخدام نتيجة نموذج الشبكة إذا كانت أكثر ثقة
                final_result = network_result
                final_result['attack_type'] = self._determine_attack_type(message)
                final_result['risk_level'] = self._get_risk_level(final_result['prediction'], final_result['confidence'])
            else:
                # استخدام نتيجة نموذج النصوص
                final_result = {
                    'prediction': 1 if text_result['category'] != 'Normal' else 0,
                    'confidence': text_result['confidence'],
                    'attack_type': text_result['category'],
                    'risk_level': self._get_risk_level(1 if text_result['category'] != 'Normal' else 0, text_result['confidence']),
                    'model_used': 'Text_Classification'
                }
            
            # إضافة معلومات إضافية
            final_result.update({
                'blocking_action': self._get_blocking_action(final_result['risk_level'], final_result['confidence'], final_result['attack_type']),
                'timestamp': datetime.now().isoformat(),
                'system_name': system_name,
                'source_ip': source_ip
            })
            
            return final_result
            
        except Exception as e:
            logger.error(f"❌ خطأ في التصنيف: {e}")
            return self._fallback_classification(log_data)
    
    def classify_text_message(self, message):
        """
        تصنيف رسالة نصية باستخدام نموذج النصوص
        """
        try:
            if not message:
                return {"category": "Normal", "confidence": 0.0}
            
            if self.text_model:
                # استخدام النموذج الموجود
                if isinstance(self.text_model, dict) and "pipeline" in self.text_model:
                    pipeline = self.text_model["pipeline"]
                    le = self.text_model.get("label_encoder")
                    
                    try:
                        proba = pipeline.predict_proba([message])[0]
                        pred_idx = int(proba.argmax())
                        confidence = float(proba.max())
                    except Exception:
                        pred_idx = int(pipeline.predict([message])[0]) if le else 0
                        confidence = 0.6
                    
                    if le is not None:
                        try:
                            category = str(le.inverse_transform([pred_idx])[0])
                        except Exception:
                            category = str(pred_idx)
                    else:
                        category = str(pred_idx)
                    
                    return {"category": category, "confidence": confidence}
                else:
                    # النموذج هو pipeline مباشر
                    try:
                        proba = self.text_model.predict_proba([message])[0]
                        pred_idx = int(proba.argmax())
                        confidence = float(proba.max())
                        category = f"Class_{pred_idx}"
                    except Exception:
                        pred_idx = int(self.text_model.predict([message])[0])
                        confidence = 0.6
                        category = f"Class_{pred_idx}"
                    
                    return {"category": category, "confidence": confidence}
            else:
                # تصنيف بسيط بناءً على الكلمات المفتاحية
                return self._simple_text_classification(message)
                
        except Exception as e:
            logger.warning(f"⚠️ تعذر تصنيف النص: {e}")
            return {"category": "Normal", "confidence": 0.0}
    
    def _simple_text_classification(self, message):
        """
        تصنيف نصي بسيط بناءً على الكلمات المفتاحية
        """
        message_lower = message.lower()
        
        # كلمات مفتاحية للتهديدات
        threat_keywords = {
            'sql_injection': ['sql', 'injection', 'union', 'select', 'drop', 'insert', 'update', 'delete', 'or 1=1', "' or", '" or', '--', '/*', '*/'],
            'xss': ['xss', 'script', 'javascript', 'cross-site', '<script>', 'alert(', 'document.', 'onclick', 'onload', 'onerror'],
            'brute_force': ['brute', 'force', 'multiple', 'failed', 'login', 'attempts', 'password', 'repeated', 'consecutive'],
            'malware': ['malware', 'virus', 'trojan', 'worm', 'ransomware', 'infected', 'malicious', 'backdoor', 'rootkit'],
            'phishing': ['phishing', 'suspicious', 'email', 'link', 'credential', 'harvest', 'fake', 'spoof', 'impersonation'],
            'ddos': ['ddos', 'flood', 'overwhelm', 'traffic', 'bandwidth', 'denial', 'service', 'distributed', 'attack', 'botnet']
        }
        
        # فحص الكلمات المفتاحية
        max_score = 0
        detected_category = 'Normal'
        
        for category, keywords in threat_keywords.items():
            score = sum(1 for keyword in keywords if keyword in message_lower)
            if score > max_score:
                max_score = score
                detected_category = category
        
        # حساب الثقة بناءً على عدد التطابقات
        if max_score > 0:
            confidence = min(0.9, 0.3 + (max_score * 0.1))
        else:
            confidence = 0.2  # ثقة منخفضة للنشاط العادي
        
        return {"category": detected_category, "confidence": confidence}
    
    def _determine_attack_type(self, message):
        """
        تحديد نوع الهجوم بناءً على الرسالة
        """
        message_lower = message.lower()
        
        if any(word in message_lower for word in ['sql', 'injection', 'union', 'select']):
            return 'SQL Injection'
        elif any(word in message_lower for word in ['xss', 'script', 'javascript']):
            return 'Cross-Site Scripting (XSS)'
        elif any(word in message_lower for word in ['brute', 'force', 'multiple', 'failed']):
            return 'Brute Force Attack'
        elif any(word in message_lower for word in ['malware', 'virus', 'trojan']):
            return 'Malware Detection'
        elif any(word in message_lower for word in ['phishing', 'suspicious', 'email']):
            return 'Phishing Attempt'
        elif any(word in message_lower for word in ['ddos', 'flood', 'overwhelm']):
            return 'DDoS Attack'
        else:
            return 'General Threat'
    
    def _get_risk_level(self, prediction, confidence):
        """
        تحديد مستوى المخاطر
        """
        if prediction == 1:
            if confidence >= 0.8:
                return 'critical'
            elif confidence >= 0.6:
                return 'high'
            else:
                return 'medium'
        else:
            return 'low'
    
    def _get_blocking_action(self, risk_level, confidence, attack_type):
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
    
    def _fallback_classification(self, log_data):
        """
        تصنيف احتياطي في حالة فشل جميع النماذج
        """
        message = log_data.get('message', '').lower()
        
        # تصنيف بسيط بناءً على الكلمات المفتاحية
        threat_keywords = ['attack', 'hack', 'injection', 'malware', 'virus', 'breach', 'sql', 'xss', 'ddos']
        is_threat = any(keyword in message for keyword in threat_keywords)
        
        return {
            'prediction': 1 if is_threat else 0,
            'confidence': 0.6 if is_threat else 0.3,
            'risk_level': 'high' if is_threat else 'low',
            'attack_type': 'General Threat' if is_threat else 'normal',
            'blocking_action': {'action': 'monitor', 'duration': 'ongoing', 'description': 'Fallback classification'},
            'timestamp': datetime.now().isoformat(),
            'model_used': 'Fallback_Simple'
        }
    
    def get_model_info(self):
        """
        معلومات عن النماذج
        """
        return {
            'text_model_loaded': self.text_model is not None,
            'network_model_loaded': self.network_model is not None,
            'text_model_path': self.text_model_path,
            'network_model_path': self.network_model_path,
            'text_model_exists': os.path.exists(self.text_model_path),
            'network_model_exists': os.path.exists(self.network_model_path),
            'ai_model_dir': self.ai_model_dir,
            'description': 'Unified AI Classifier using models from ai_model folder'
        }

# إنشاء instance للاستخدام
unified_classifier = UnifiedAIClassifier()

