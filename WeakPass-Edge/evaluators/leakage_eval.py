"""
泄露评估器：检测口令是否出现在已泄露口令库中
属于"已知攻击面风险"，比纯规则更接近真实威胁
"""

from typing import Dict, Set, Optional
import os


class LeakageEvaluator:
    """泄露风险评估器"""
    
    def __init__(self, leak_db_path: str = None, config: Dict = None):
        self.config = config or {}
        self.leak_db_path = leak_db_path or "data/leaked_passwords.txt"
        self.leaked_passwords: Set[str] = set()
        self._load_leak_database()
    
    def _load_leak_database(self):
        """加载泄露口令库"""
        if os.path.exists(self.leak_db_path):
            try:
                with open(self.leak_db_path, 'r', encoding='utf-8') as f:
                    for line in f:
                        password = line.strip()
                        if password:
                            self.leaked_passwords.add(password.lower())
            except Exception as e:
                print(f"Warning: Failed to load leak database: {e}")
                self.leaked_passwords = set()
        else:
            # 如果没有文件，使用内置的常见弱口令
            self.leaked_passwords = self._get_default_weak_passwords()
    
    def _get_default_weak_passwords(self) -> Set[str]:
        """返回默认的常见弱口令列表"""
        return {
            '123456', 'password', '123456789', '12345678', '12345',
            '1234567', '1234567890', 'qwerty', 'abc123', '111111',
            '123123', 'admin', 'letmein', 'welcome', 'monkey',
            '1234', 'dragon', 'password1', 'qwerty123', 'root',
            'toor', 'admin123', 'pass', 'test', 'guest'
        }
    
    def evaluate(self, password: str) -> int:
        """
        评估口令泄露风险
        
        Args:
            password: 待评估口令
        
        Returns:
            泄露风险分 (0-100)，分数越高风险越大
        """
        if not password:
            return 100
        
        password_lower = password.lower()
        
        # 完全匹配泄露库
        if password_lower in self.leaked_passwords:
            return 100
        
        # 检查是否包含泄露口令作为子串
        for leaked in self.leaked_passwords:
            if len(leaked) >= 4 and leaked in password_lower:
                return 80
        
        # 检查常见模式（即使不在库中，但符合常见弱口令模式）
        if self._check_common_weak_patterns(password):
            return 60
        
        return 0
    
    def _check_common_weak_patterns(self, password: str) -> bool:
        """检查常见弱口令模式"""
        password_lower = password.lower()
        
        # 纯数字序列
        if password.isdigit() and len(password) <= 8:
            return True
        
        # 纯字母且长度较短
        if password.isalpha() and len(password) <= 6:
            return True
        
        # 常见单词后跟数字
        common_words = ['password', 'admin', 'welcome', 'qwerty', 'abc', 'test']
        for word in common_words:
            if password_lower.startswith(word):
                return True
        
        return False
    
    def add_leaked_password(self, password: str):
        """动态添加泄露口令到库中"""
        if password:
            self.leaked_passwords.add(password.lower())
