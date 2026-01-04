"""
重用评估器：检测口令是否与历史口令或其他账户重用
重用风险是横向攻击的入口
"""

from typing import Dict, List, Set, Optional
import hashlib


class ReuseEvaluator:
    """口令重用风险评估器"""
    
    def __init__(self, config: Dict = None):
        self.config = config or {}
    
    def evaluate(self, password: str, history_passwords: List[str] = None, 
                 other_accounts_passwords: List[str] = None) -> int:
        """
        评估口令重用风险
        
        Args:
            password: 待评估口令
            history_passwords: 用户历史口令列表
            other_accounts_passwords: 用户其他账户的口令列表
        
        Returns:
            重用风险分 (0-100)，分数越高风险越大
        """
        if not password:
            return 100
        
        risk_score = 0
        
        # 检查历史口令重用
        if history_passwords:
            risk_score = max(risk_score, self._check_history_reuse(
                password, history_passwords
            ))
        
        # 检查其他账户重用
        if other_accounts_passwords:
            risk_score = max(risk_score, self._check_cross_account_reuse(
                password, other_accounts_passwords
            ))
        
        return min(100, risk_score)
    
    def _check_history_reuse(self, password: str, history_passwords: List[str]) -> int:
        """检查是否与历史口令重用"""
        password_lower = password.lower()
        password_hash = self._hash_password(password)
        
        for hist_pass in history_passwords:
            if not hist_pass:
                continue
            
            hist_pass_lower = hist_pass.lower()
            hist_pass_hash = self._hash_password(hist_pass)
            
            # 完全相同
            if password_hash == hist_pass_hash or password_lower == hist_pass_lower:
                return 100
            
            # 高度相似（编辑距离很小）
            similarity = self._calculate_similarity(password_lower, hist_pass_lower)
            if similarity > 0.9:
                return 90
            elif similarity > 0.8:
                return 70
            elif similarity > 0.7:
                return 50
            
            # 包含关系
            if len(hist_pass) >= 4:
                if hist_pass_lower in password_lower or password_lower in hist_pass_lower:
                    return 60
        
        return 0
    
    def _check_cross_account_reuse(self, password: str, 
                                   other_accounts_passwords: List[str]) -> int:
        """检查是否与其他账户口令重用"""
        password_lower = password.lower()
        password_hash = self._hash_password(password)
        
        for other_pass in other_accounts_passwords:
            if not other_pass:
                continue
            
            other_pass_lower = other_pass.lower()
            other_pass_hash = self._hash_password(other_pass)
            
            # 完全相同
            if password_hash == other_pass_hash or password_lower == other_pass_lower:
                return 100
            
            # 高度相似
            similarity = self._calculate_similarity(password_lower, other_pass_lower)
            if similarity > 0.9:
                return 85
            elif similarity > 0.8:
                return 65
        
        return 0
    
    def _hash_password(self, password: str) -> str:
        """计算口令哈希（用于比较）"""
        return hashlib.md5(password.encode('utf-8')).hexdigest()
    
    def _calculate_similarity(self, str1: str, str2: str) -> float:
        """计算两个字符串的相似度（使用编辑距离）"""
        if not str1 or not str2:
            return 0.0
        
        if str1 == str2:
            return 1.0
        
        # 简化的相似度计算：最长公共子序列
        max_len = max(len(str1), len(str2))
        if max_len == 0:
            return 1.0
        
        lcs_len = self._lcs_length(str1, str2)
        return lcs_len / max_len
    
    def _lcs_length(self, str1: str, str2: str) -> int:
        """计算最长公共子序列长度"""
        m, n = len(str1), len(str2)
        dp = [[0] * (n + 1) for _ in range(m + 1)]
        
        for i in range(1, m + 1):
            for j in range(1, n + 1):
                if str1[i - 1] == str2[j - 1]:
                    dp[i][j] = dp[i - 1][j - 1] + 1
                else:
                    dp[i][j] = max(dp[i - 1][j], dp[i][j - 1])
        
        return dp[m][n]
