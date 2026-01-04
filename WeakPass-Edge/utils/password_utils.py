"""
口令工具函数
"""

import re
import random
import string
from typing import List, Optional


def is_password_valid(password: str, min_length: int = 8) -> bool:
    """检查口令是否符合基本要求"""
    if not password or len(password) < min_length:
        return False
    return True


def generate_random_password(length: int = 16, 
                             include_upper: bool = True,
                             include_lower: bool = True,
                             include_digits: bool = True,
                             include_special: bool = True) -> str:
    """生成随机强口令"""
    chars = ""
    
    if include_lower:
        chars += string.ascii_lowercase
    if include_upper:
        chars += string.ascii_uppercase
    if include_digits:
        chars += string.digits
    if include_special:
        chars += "!@#$%^&*()_+-=[]{}|;:,.<>?"
    
    if not chars:
        chars = string.ascii_letters + string.digits
    
    return ''.join(random.choice(chars) for _ in range(length))


def mask_password(password: str, show_first: int = 1, show_last: int = 1) -> str:
    """脱敏口令"""
    if not password:
        return ""
    if len(password) <= show_first + show_last:
        return "*" * len(password)
    return password[:show_first] + "*" * (len(password) - show_first - show_last) + password[-show_last:]


def calculate_password_strength(password: str) -> float:
    """计算口令强度（0-1之间）"""
    if not password:
        return 0.0
    
    score = 0.0
    
    # 长度得分
    length_score = min(1.0, len(password) / 20.0)
    score += length_score * 0.3
    
    # 字符集多样性得分
    has_lower = bool(re.search(r'[a-z]', password))
    has_upper = bool(re.search(r'[A-Z]', password))
    has_digit = bool(re.search(r'\d', password))
    has_special = bool(re.search(r'[^a-zA-Z0-9]', password))
    
    charset_count = sum([has_lower, has_upper, has_digit, has_special])
    charset_score = charset_count / 4.0
    score += charset_score * 0.4
    
    # 模式复杂度得分
    pattern_score = 1.0
    if re.search(r'(.)\1{2,}', password):  # 连续字符
        pattern_score -= 0.2
    if password.isdigit() or password.isalpha():
        pattern_score -= 0.3
    
    score += pattern_score * 0.3
    
    return min(1.0, max(0.0, score))

