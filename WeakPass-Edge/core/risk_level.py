"""
风险分级模块：将综合评分映射为风险等级
对应论文中的风险分级逻辑
"""

from typing import Dict
import yaml
import os


class RiskLevel:
    """风险等级映射器"""
    
    def __init__(self, config_path: str = "config/risk_threshold.yaml"):
        self.levels = {
            'low': {'min': 0, 'max': 30, 'description': '低风险'},
            'medium': {'min': 31, 'max': 60, 'description': '中风险'},
            'high': {'min': 61, 'max': 80, 'description': '高风险'},
            'critical': {'min': 81, 'max': 100, 'description': '极高风险'}
        }
        self._load_config(config_path)
    
    def _load_config(self, config_path: str):
        """从配置文件加载风险等级阈值"""
        if os.path.exists(config_path):
            try:
                with open(config_path, 'r', encoding='utf-8') as f:
                    config = yaml.safe_load(f)
                    if 'risk_levels' in config:
                        self.levels = config['risk_levels']
            except Exception as e:
                print(f"Warning: Failed to load risk levels from config: {e}")
    
    def get_risk_level(self, total_score: int) -> str:
        """
        根据综合评分获取风险等级
        
        Args:
            total_score: 综合风险分 (0-100)
        
        Returns:
            风险等级: 'low', 'medium', 'high', 'critical'
        """
        total_score = max(0, min(100, total_score))
        
        for level_name, level_config in self.levels.items():
            min_score = level_config.get('min', 0)
            max_score = level_config.get('max', 100)
            if min_score <= total_score <= max_score:
                return level_name
        
        # 默认返回高风险
        return 'high'
    
    def get_level_description(self, level: str) -> str:
        """获取风险等级描述"""
        return self.levels.get(level, {}).get('description', '未知风险')
    
    def get_all_levels(self) -> Dict:
        """获取所有风险等级配置"""
        return self.levels.copy()

