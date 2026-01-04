"""
PII评估器：检测口令是否包含用户名、手机号、生日等个人信息
体现"弱口令不是短，而是可被针对"的理念
"""

import re
from typing import Dict, List, Optional


class PIIEvaluator:
    """个人信息风险评估器"""
    
    def __init__(self, config: Dict = None):
        self.config = config or {}
    
    def evaluate(self, password: str, pii_info: Dict = None) -> int:
        """
        评估口令中的PII风险
        
        Args:
            password: 待评估口令
            pii_info: 用户个人信息字典，包含：
                - username: 用户名
                - phone: 手机号
                - email: 邮箱
                - birthday: 生日 (YYYY-MM-DD)
                - id_card: 身份证号
        
        Returns:
            PII风险分 (0-100)，分数越高风险越大
        """
        if not password:
            return 100
        
        pii_info = pii_info or {}
        risk_score = 0
        
        # 检查是否包含用户名
        if 'username' in pii_info and pii_info['username']:
            username = pii_info['username'].lower()
            if username.lower() in password.lower():
                risk_score += 40
            # 检查反向
            if username[::-1].lower() in password.lower():
                risk_score += 30
        
        # 检查手机号
        if 'phone' in pii_info and pii_info['phone']:
            phone = self._normalize_phone(pii_info['phone'])
            password_normalized = self._normalize_phone(password)
            if phone in password_normalized:
                risk_score += 50
        
        # 检查生日相关
        if 'birthday' in pii_info and pii_info['birthday']:
            birthday_patterns = self._extract_birthday_patterns(pii_info['birthday'])
            for pattern in birthday_patterns:
                if pattern in password:
                    risk_score += 40
        
        # 检查身份证号片段
        if 'id_card' in pii_info and pii_info['id_card']:
            id_card = pii_info['id_card']
            # 检查后6位（常见弱口令）
            if len(id_card) >= 6:
                last_six = id_card[-6:]
                if last_six in password:
                    risk_score += 50
        
        # 检查邮箱本地部分
        if 'email' in pii_info and pii_info['email']:
            email = pii_info['email']
            local_part = email.split('@')[0] if '@' in email else email
            if local_part.lower() in password.lower():
                risk_score += 30
        
        # 检查常见个人信息模式
        risk_score += self._check_common_pii_patterns(password)
        
        return min(100, risk_score)
    
    def _normalize_phone(self, text: str) -> str:
        """标准化手机号格式（移除空格、横线等）"""
        return re.sub(r'[^\d]', '', text)
    
    def _extract_birthday_patterns(self, birthday: str) -> List[str]:
        """提取生日的各种格式模式"""
        patterns = []
        
        # 假设生日格式为 YYYY-MM-DD
        if re.match(r'\d{4}-\d{2}-\d{2}', birthday):
            parts = birthday.split('-')
            year = parts[0]
            month = parts[1]
            day = parts[2]
            
            # YYYYMMDD
            patterns.append(f"{year}{month}{day}")
            # YYMMDD
            patterns.append(f"{year[2:]}{month}{day}")
            # MMDDYYYY
            patterns.append(f"{month}{day}{year}")
            # DDMMYYYY
            patterns.append(f"{day}{month}{year}")
            # YYYY
            patterns.append(year)
            # MMDD
            patterns.append(f"{month}{day}")
            # DDMM
            patterns.append(f"{day}{month}")
        
        return patterns
    
    def _check_common_pii_patterns(self, password: str) -> int:
        """检查常见的个人信息模式"""
        risk_score = 0
        
        # 检查是否包含常见姓名拼音（示例）
        common_names = ['zhang', 'wang', 'li', 'liu', 'chen']
        password_lower = password.lower()
        for name in common_names:
            if name in password_lower:
                risk_score += 15
        
        # 检查年份（1900-2024）
        year_pattern = r'19\d{2}|20[0-2]\d'
        if re.search(year_pattern, password):
            risk_score += 20
        
        return risk_score

