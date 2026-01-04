"""
风险评估引擎：串联四维评估 -> 融合 -> 分级
这是口令风险评估的完整执行链路
"""

from typing import Dict, Optional
import sys
import os

# 添加项目根目录到路径
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from evaluators.structure_eval import StructureEvaluator
from evaluators.pii_eval import PIIEvaluator
from evaluators.leakage_eval import LeakageEvaluator
from evaluators.reuse_eval import ReuseEvaluator
from core.score_fusion import ScoreFusion
from core.risk_level import RiskLevel


class RiskEngine:
    """口令风险评估引擎"""
    
    def __init__(self, config: Dict = None):
        self.config = config or {}
        
        # 初始化评估器
        self.structure_eval = StructureEvaluator(config)
        self.pii_eval = PIIEvaluator(config)
        
        leak_db_path = self.config.get('leak_db_path', 'data/leaked_passwords.txt')
        self.leakage_eval = LeakageEvaluator(leak_db_path, config)
        self.reuse_eval = ReuseEvaluator(config)
        
        # 初始化融合器和分级器
        self.score_fusion = ScoreFusion()
        self.risk_level = RiskLevel()
    
    def assess_password_risk(self, password: str, user_context: Dict = None) -> Dict:
        """
        评估口令风险（完整链路）
        
        Args:
            password: 待评估口令
            user_context: 用户上下文信息，包含：
                - pii_info: 个人信息字典
                - history_passwords: 历史口令列表
                - other_accounts_passwords: 其他账户口令列表
        
        Returns:
            评估结果字典：
            {
                'password': 口令（已脱敏）,
                'structure_score': 结构风险分,
                'pii_score': PII风险分,
                'leakage_score': 泄露风险分,
                'reuse_score': 重用风险分,
                'total_score': 综合风险分,
                'risk_level': 风险等级,
                'risk_description': 风险描述,
                'details': 详细信息
            }
        """
        user_context = user_context or {}
        
        # 1. 四维评估
        structure_score = self.structure_eval.evaluate(password)
        pii_info = user_context.get('pii_info', {})
        pii_score = self.pii_eval.evaluate(password, pii_info)
        leakage_score = self.leakage_eval.evaluate(password)
        
        history_passwords = user_context.get('history_passwords', [])
        other_accounts_passwords = user_context.get('other_accounts_passwords', [])
        reuse_score = self.reuse_eval.evaluate(password, history_passwords, 
                                              other_accounts_passwords)
        
        # 2. 评分融合
        total_score = self.score_fusion.fuse_scores(
            structure_score, pii_score, leakage_score, reuse_score
        )
        
        # 3. 风险分级
        risk_level = self.risk_level.get_risk_level(total_score)
        risk_description = self.risk_level.get_level_description(risk_level)
        
        # 4. 构建结果
        result = {
            'password': self._mask_password(password),
            'structure_score': structure_score,
            'pii_score': pii_score,
            'leakage_score': leakage_score,
            'reuse_score': reuse_score,
            'total_score': total_score,
            'risk_level': risk_level,
            'risk_description': risk_description,
            'details': {
                'structure': {
                    'score': structure_score,
                    'comment': self._get_structure_comment(structure_score)
                },
                'pii': {
                    'score': pii_score,
                    'comment': self._get_pii_comment(pii_score)
                },
                'leakage': {
                    'score': leakage_score,
                    'comment': self._get_leakage_comment(leakage_score)
                },
                'reuse': {
                    'score': reuse_score,
                    'comment': self._get_reuse_comment(reuse_score)
                }
            }
        }
        
        return result
    
    def _mask_password(self, password: str) -> str:
        """脱敏口令（仅显示前后各1个字符）"""
        if not password or len(password) <= 2:
            return '*' * len(password) if password else ''
        return password[0] + '*' * (len(password) - 2) + password[-1]
    
    def _get_structure_comment(self, score: int) -> str:
        """获取结构风险评价"""
        if score >= 80:
            return "口令结构过于简单，长度不足或字符集单一"
        elif score >= 60:
            return "口令结构存在明显弱点，建议增强复杂度"
        elif score >= 40:
            return "口令结构基本合格，仍有改进空间"
        else:
            return "口令结构良好"
    
    def _get_pii_comment(self, score: int) -> str:
        """获取PII风险评价"""
        if score >= 70:
            return "口令包含明显的个人信息，容易被定向攻击"
        elif score >= 50:
            return "口令可能包含个人信息，存在被猜解风险"
        elif score >= 30:
            return "口令与个人信息存在一定关联"
        else:
            return "未检测到明显的个人信息关联"
    
    def _get_leakage_comment(self, score: int) -> str:
        """获取泄露风险评价"""
        if score >= 80:
            return "口令出现在已知泄露库中，风险极高"
        elif score >= 60:
            return "口令符合常见弱口令模式，存在泄露风险"
        else:
            return "未发现明显的泄露风险"
    
    def _get_reuse_comment(self, score: int) -> str:
        """获取重用风险评价"""
        if score >= 80:
            return "口令与历史或其他账户口令高度相似，重用风险高"
        elif score >= 60:
            return "口令存在一定重用风险"
        else:
            return "未发现明显的重用风险"

