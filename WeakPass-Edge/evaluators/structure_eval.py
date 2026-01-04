"""
结构评估器：评估口令长度、字符集、模式复杂度
输出结构风险分，越规则、越短，风险分越高
"""

import re
from typing import Dict


class StructureEvaluator:
    """结构风险评估器"""
    
    def __init__(self, config: Dict = None):
        self.config = config or {}
        # 长度风险权重
        self.length_weight = 0.4
        # 字符集权重
        self.charset_weight = 0.3
        # 模式复杂度权重
        self.pattern_weight = 0.3
    
    def evaluate(self, password: str) -> int:
        """
        评估口令结构风险
        
        Args:
            password: 待评估口令
        
        Returns:
            结构风险分 (0-100)，分数越高风险越大
        """
        if not password:
            return 100
        
        length_score = self._evaluate_length(password)
        charset_score = self._evaluate_charset(password)
        pattern_score = self._evaluate_pattern(password)
        
        # 加权融合
        total_score = (
            length_score * self.length_weight +
            charset_score * self.charset_weight +
            pattern_score * self.pattern_weight
        )
        
        return min(100, max(0, int(total_score)))
    
    def _evaluate_length(self, password: str) -> int:
        """评估长度风险：越短风险越高"""
        length = len(password)
        
        if length < 6:
            return 100
        elif length < 8:
            return 80
        elif length < 12:
            return 50
        elif length < 16:
            return 20
        else:
            return 10
    
    def _evaluate_charset(self, password: str) -> int:
        """评估字符集风险：字符种类越少风险越高"""
        has_lower = bool(re.search(r'[a-z]', password))
        has_upper = bool(re.search(r'[A-Z]', password))
        has_digit = bool(re.search(r'\d', password))
        has_special = bool(re.search(r'[^a-zA-Z0-9]', password))
        
        charset_count = sum([has_lower, has_upper, has_digit, has_special])
        
        if charset_count == 1:
            return 90
        elif charset_count == 2:
            return 60
        elif charset_count == 3:
            return 30
        else:
            return 10
    
    def _evaluate_pattern(self, password: str) -> int:
        """评估模式风险：越规则风险越高"""
        risk_score = 0
        
        # 检查连续字符（如aaa, 123）
        if re.search(r'(.)\1{2,}', password):
            risk_score += 30
        
        # 检查顺序字符（如abc, 123）
        if self._has_sequential_chars(password):
            risk_score += 25
        
        # 检查键盘模式（如qwerty）
        if self._has_keyboard_pattern(password):
            risk_score += 25
        
        # 检查纯数字
        if password.isdigit():
            risk_score += 20
        
        # 检查纯字母
        if password.isalpha():
            risk_score += 15
        
        return min(100, risk_score)
    
    def _has_sequential_chars(self, password: str) -> bool:
        """检测是否包含连续字符序列"""
        password_lower = password.lower()
        for i in range(len(password_lower) - 2):
            seq1 = ord(password_lower[i])
            seq2 = ord(password_lower[i + 1])
            seq3 = ord(password_lower[i + 2])
            
            if (seq2 == seq1 + 1 and seq3 == seq2 + 1) or \
               (seq2 == seq1 - 1 and seq3 == seq2 - 1):
                return True
        return False
    
    def _has_keyboard_pattern(self, password: str) -> bool:
        """检测键盘模式"""
        keyboard_rows = [
            "qwertyuiop",
            "asdfghjkl",
            "zxcvbnm",
            "1234567890"
        ]
        
        password_lower = password.lower()
        for row in keyboard_rows:
            for i in range(len(row) - 2):
                pattern = row[i:i+3]
                if pattern in password_lower:
                    return True
        return False

