"""
评分融合模块：将四维评分进行加权融合
非简单平均，权重可配置，高风险维度可主导结果
"""

from typing import Dict, Tuple
import yaml
import os


class ScoreFusion:
    """评分融合器"""
    
    def __init__(self, config_path: str = "config/risk_threshold.yaml"):
        self.weights = {
            'structure': 0.25,
            'pii': 0.30,
            'leakage': 0.30,
            'reuse': 0.15
        }
        self._load_weights(config_path)
    
    def _load_weights(self, config_path: str):
        """从配置文件加载权重"""
        if os.path.exists(config_path):
            try:
                with open(config_path, 'r', encoding='utf-8') as f:
                    config = yaml.safe_load(f)
                    if 'weights' in config:
                        self.weights = config['weights']
            except Exception as e:
                print(f"Warning: Failed to load weights from config: {e}")
    
    def fuse_scores(self, structure_score: int, pii_score: int, 
                   leakage_score: int, reuse_score: int) -> int:
        """
        融合四维评分
        
        Args:
            structure_score: 结构风险分 (0-100)
            pii_score: PII风险分 (0-100)
            leakage_score: 泄露风险分 (0-100)
            reuse_score: 重用风险分 (0-100)
        
        Returns:
            综合风险分 (0-100)
        """
        # 加权平均
        weighted_sum = (
            structure_score * self.weights.get('structure', 0.25) +
            pii_score * self.weights.get('pii', 0.30) +
            leakage_score * self.weights.get('leakage', 0.30) +
            reuse_score * self.weights.get('reuse', 0.15)
        )
        
        # 高风险维度主导机制：如果任一维度得分很高，适当提高总分
        max_score = max(structure_score, pii_score, leakage_score, reuse_score)
        if max_score >= 80:
            # 高风险维度主导，使用加权平均和最大值的组合
            final_score = weighted_sum * 0.7 + max_score * 0.3
        elif max_score >= 60:
            final_score = weighted_sum * 0.85 + max_score * 0.15
        else:
            final_score = weighted_sum
        
        return min(100, max(0, int(final_score)))
    
    def get_weights(self) -> Dict[str, float]:
        """获取当前权重配置"""
        return self.weights.copy()
    
    def set_weights(self, weights: Dict[str, float]):
        """设置权重配置"""
        total = sum(weights.values())
        if total > 0:
            # 归一化
            self.weights = {k: v / total for k, v in weights.items()}
        else:
            self.weights = weights

