"""
策略映射器：风险等级 -> 防火墙策略动作
风险评估逻辑与网络设备解耦，便于升级与扩展
"""

from typing import Dict, Optional
import yaml
import os


class PolicyMapper:
    """防火墙策略映射器"""
    
    def __init__(self, config_path: str = "config/firewall_policy.yaml"):
        self.policies = {
            'low': {
                'action': 'allow',
                'description': '允许访问',
                'rate_limit': None,
                'log_level': 'info'
            },
            'medium': {
                'action': 'allow_with_monitor',
                'description': '允许访问但加强监控',
                'rate_limit': 100,
                'log_level': 'warning'
            },
            'high': {
                'action': 'rate_limit',
                'description': '限制访问速率',
                'rate_limit': 10,
                'log_level': 'warning',
                'block_duration': None
            },
            'critical': {
                'action': 'block',
                'description': '阻断访问',
                'rate_limit': 0,
                'log_level': 'error',
                'block_duration': 3600
            }
        }
        self._load_config(config_path)
    
    def _load_config(self, config_path: str):
        """从配置文件加载策略映射"""
        if os.path.exists(config_path):
            try:
                with open(config_path, 'r', encoding='utf-8') as f:
                    config = yaml.safe_load(f)
                    if 'policies' in config:
                        self.policies = config['policies']
            except Exception as e:
                print(f"Warning: Failed to load policy config: {e}")
    
    def map_risk_to_policy(self, risk_level: str) -> Dict:
        """
        将风险等级映射为防火墙策略
        
        Args:
            risk_level: 风险等级 ('low', 'medium', 'high', 'critical')
        
        Returns:
            防火墙策略字典，包含：
            - action: 动作类型
            - description: 策略描述
            - rate_limit: 速率限制（每分钟请求数）
            - log_level: 日志级别
            - block_duration: 阻断时长（秒，仅block时有效）
        """
        policy = self.policies.get(risk_level, self.policies['high'])
        return policy.copy()
    
    def get_all_policies(self) -> Dict:
        """获取所有策略配置"""
        return self.policies.copy()

