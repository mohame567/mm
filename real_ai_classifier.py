#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Real AI Classifier using UNSW-NB15 model
"""

import joblib
import pandas as pd
import numpy as np
from datetime import datetime
import logging
import os
import re
import hashlib

# إعداد الـ logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class RealCyberSecurityClassifier:
    """
    كلاس للتصنيف باستخدام نموذج UNSW-NB15 الحقيقي
    """
    
    def __init__(self, model_path="ai_model/unsw_pipeline_rf.joblib"):
        """
        تحميل النموذج المدرب
        """
        self.model_path = model_path
        self.model = None
        self.feature_columns = None
        self.load_model()
    
    def load_model(self):
        """
        تحميل النموذج من الملف
        """
        try:
            if os.path.exists(self.model_path):
                self.model = joblib.load(self.model_path)
                logger.info("✅ تم تحميل النموذج الحقيقي UNSW-NB15 بنجاح")
                
                # الحصول على أسماء الأعمدة المطلوبة
                self._get_feature_columns()
                return True
            else:
                logger.error(f"❌ ملف النموذج غير موجود: {self.model_path}")
                return False
        except Exception as e:
            logger.error(f"❌ خطأ في تحميل النموذج: {e}")
            return False
    
    def _get_feature_columns(self):
        """
        الحصول على أسماء الأعمدة المطلوبة للنموذج
        """
        try:
            # الأعمدة المطلوبة للنموذج UNSW-NB15 (بدون id, attack_cat, label)
            self.feature_columns = [
                'dur', 'proto', 'service', 'state', 'spkts', 'dpkts', 'sbytes', 'dbytes', 'rate',
                'sttl', 'dttl', 'sload', 'dload', 'sloss', 'dloss', 'sinpkt', 'dinpkt', 'sjit', 'djit',
                'swin', 'stcpb', 'dtcpb', 'dwin', 'tcprtt', 'synack', 'ackdat', 'smean', 'dmean',
                'trans_depth', 'response_body_len', 'ct_srv_src', 'ct_state_ttl', 'ct_dst_ltm',
                'ct_src_dport_ltm', 'ct_dst_sport_ltm', 'ct_dst_src_ltm', 'is_ftp_login', 'ct_ftp_cmd',
                'ct_flw_http_mthd', 'ct_src_ltm', 'ct_srv_dst', 'is_sm_ips_ports'
            ]
            
            logger.info(f"✅ تم تحديد {len(self.feature_columns)} عمود مطلوب")
            return True
        except Exception as e:
            logger.error(f"❌ خطأ في تحديد الأعمدة: {e}")
            return False
    
    def extract_network_features(self, log_data):
        """
        استخراج خصائص الشبكة من رسالة اللوج
        """
        message = log_data.get('message', '').lower()
        source_ip = log_data.get('source_ip', '192.168.1.100')
        system_name = log_data.get('system_name', 'Bank System')
        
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
        # البحث عن أرقام تشير إلى الوقت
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
                # تحويل للثواني
                if 'min' in pattern or 'm)' in pattern:
                    value *= 60
                elif 'hour' in pattern or 'hr' in pattern or 'h)' in pattern:
                    value *= 3600
                return min(value, 1000)  # حد أقصى 1000 ثانية
        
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
            return 'tcp'  # HTTP uses TCP
        elif 'https' in message:
            return 'tcp'  # HTTPS uses TCP
        else:
            return 'tcp'  # افتراضي
    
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
            return '-'  # غير محدد
    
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
            return 'FIN'  # افتراضي
    
    def _extract_source_packets(self, message):
        """عدد الحزم من المصدر"""
        # البحث عن أرقام تشير إلى الحزم
        packet_patterns = [
            r'(\d+)\s*(?:packets?|pkts?)',
            r'(\d+)\s*(?:requests?|queries?)',
            r'(\d+)\s*(?:attempts?|tries?)'
        ]
        
        for pattern in packet_patterns:
            match = re.search(pattern, message)
            if match:
                return min(int(match.group(1)), 1000)
        
        # قيم افتراضية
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
        # البحث عن أحجام البيانات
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
                return min(value, 1000000)  # حد أقصى 1MB
        
        # قيم افتراضية بناءً على نوع الرسالة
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
        تصنيف اللوج باستخدام النموذج الحقيقي
        """
        try:
            if not self.model:
                logger.error("❌ النموذج غير محمل")
                return self._fallback_classification(log_data)
            
            # استخراج الخصائص
            features = self.extract_network_features(log_data)
            
            # تحويل للـ DataFrame
            feature_df = pd.DataFrame([features])
            
            # التأكد من وجود جميع الأعمدة المطلوبة
            for col in self.feature_columns:
                if col not in feature_df.columns:
                    feature_df[col] = 0  # قيمة افتراضية
            
            # إعادة ترتيب الأعمدة حسب الترتيب المطلوب
            feature_df = feature_df[self.feature_columns]
            
            # التصنيف باستخدام النموذج الحقيقي
            prediction = self.model.predict(feature_df)[0]
            prediction_proba = self.model.predict_proba(feature_df)[0]
            
            # تحديد الثقة
            confidence = max(prediction_proba)
            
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
            
            # تحديد نوع الهجوم
            attack_type = self._determine_attack_type(log_data, features)
            
            return {
                'prediction': int(prediction),
                'confidence': float(confidence),
                'risk_level': risk_level,
                'attack_type': attack_type,
                'blocking_action': self._get_blocking_action(risk_level, confidence, attack_type),
                'features': features,
                'timestamp': datetime.now().isoformat(),
                'model_used': 'UNSW-NB15_Real'
            }
            
        except Exception as e:
            logger.error(f"❌ خطأ في التصنيف بالنموذج الحقيقي: {e}")
            return self._fallback_classification(log_data)
    
    def _determine_attack_type(self, log_data, features):
        """تحديد نوع الهجوم بناءً على الخصائص"""
        message = log_data.get('message', '').lower()
        
        if 'sql' in message or 'injection' in message:
            return 'SQL Injection'
        elif 'brute' in message or 'force' in message:
            return 'Brute Force Attack'
        elif 'xss' in message or 'script' in message:
            return 'Cross-Site Scripting (XSS)'
        elif 'ddos' in message or 'flood' in message:
            return 'DDoS Attack'
        elif 'malware' in message or 'virus' in message:
            return 'Malware Detection'
        elif 'phishing' in message:
            return 'Phishing Attempt'
        else:
            return 'General Threat'
    
    def _get_blocking_action(self, risk_level, confidence, attack_type):
        """تحديد الإجراء المناسب للبلوك"""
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
        """تصنيف احتياطي في حالة فشل النموذج الحقيقي"""
        message = log_data.get('message', '').lower()
        
        # تصنيف بسيط بناءً على الكلمات المفتاحية
        threat_keywords = ['attack', 'hack', 'injection', 'malware', 'virus', 'breach']
        is_threat = any(keyword in message for keyword in threat_keywords)
        
        return {
            'prediction': 1 if is_threat else 0,
            # ثقة أقل للحالات العادية بحيث لا تظهر 80% دائماً
            'confidence': 0.7 if is_threat else 0.3,
            'risk_level': 'high' if is_threat else 'low',
            'attack_type': 'General Threat' if is_threat else 'normal',
            'blocking_action': {'action': 'monitor', 'duration': 'ongoing', 'description': 'Fallback classification'},
            'features': {},
            'timestamp': datetime.now().isoformat(),
            'model_used': 'Fallback_Simple'
        }
    
    def get_model_info(self):
        """معلومات عن النموذج"""
        return {
            'model_loaded': self.model is not None,
            'model_path': self.model_path,
            'model_type': 'UNSW-NB15 RandomForest Classifier (Real)',
            'description': 'نموذج حقيقي للكشف عن الهجمات السيبرانية مدرب على UNSW-NB15',
            'feature_count': len(self.feature_columns) if self.feature_columns else 0,
            'is_real_model': True
        }

# إنشاء instance للاستخدام
real_classifier = RealCyberSecurityClassifier()
