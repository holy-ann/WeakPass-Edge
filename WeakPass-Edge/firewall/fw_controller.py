"""
防火墙控制器：模拟防火墙规则下发、限速、阻断等操作
实验环境为模拟，逻辑符合真实防火墙工作方式
"""

from typing import Dict, Optional
import time
from datetime import datetime, timedelta


class FirewallController:
    """防火墙控制器（模拟）"""
    
    def __init__(self):
        self.active_rules = {}  # {user_id: rule_info}
        self.rate_limit_tracking = {}  # {user_id: {requests: [], last_check: timestamp}}
        self.blocked_users = {}  # {user_id: block_until_timestamp}
    
    def apply_firewall_policy(self, user_id: str, policy: Dict, 
                             password_risk_result: Dict = None) -> Dict:
        """
        应用防火墙策略
        
        Args:
            user_id: 用户ID
            policy: 策略字典（来自PolicyMapper）
            password_risk_result: 口令风险评估结果（可选）
        
        Returns:
            执行结果字典：
            {
                'success': 是否成功,
                'action': 执行的动作,
                'message': 结果消息,
                'policy_details': 策略详情
            }
        """
        action = policy.get('action', 'allow')
        result = {
            'success': True,
            'action': action,
            'message': '',
            'policy_details': policy
        }
        
        try:
            if action == 'allow':
                result['message'] = f"用户 {user_id} 允许访问"
                self._allow_access(user_id)
            
            elif action == 'allow_with_monitor':
                result['message'] = f"用户 {user_id} 允许访问，已加强监控"
                self._allow_with_monitor(user_id, policy)
            
            elif action == 'rate_limit':
                rate_limit = policy.get('rate_limit', 10)
                result['message'] = f"用户 {user_id} 已应用速率限制：{rate_limit} 次/分钟"
                self._apply_rate_limit(user_id, rate_limit)
            
            elif action == 'block':
                block_duration = policy.get('block_duration', 3600)
                result['message'] = f"用户 {user_id} 已被阻断访问，时长：{block_duration} 秒"
                self._block_user(user_id, block_duration)
            
            else:
                result['success'] = False
                result['message'] = f"未知的动作类型: {action}"
            
            # 记录策略到活动规则
            self.active_rules[user_id] = {
                'policy': policy,
                'applied_at': datetime.now(),
                'password_risk': password_risk_result
            }
        
        except Exception as e:
            result['success'] = False
            result['message'] = f"应用策略失败: {str(e)}"
        
        return result
    
    def check_access(self, user_id: str) -> Dict:
        """
        检查用户是否可以访问
        
        Args:
            user_id: 用户ID
        
        Returns:
            {
                'allowed': 是否允许访问,
                'reason': 原因,
                'remaining_block_time': 剩余阻断时间（秒，如果被阻断）
            }
        """
        # 检查是否在阻断列表中
        if user_id in self.blocked_users:
            block_until = self.blocked_users[user_id]
            if datetime.now() < block_until:
                remaining = (block_until - datetime.now()).total_seconds()
                return {
                    'allowed': False,
                    'reason': '用户已被阻断访问',
                    'remaining_block_time': int(remaining)
                }
            else:
                # 阻断时间已过，解除阻断
                del self.blocked_users[user_id]
        
        # 检查速率限制
        if user_id in self.active_rules:
            policy = self.active_rules[user_id]['policy']
            if policy.get('action') == 'rate_limit':
                rate_limit = policy.get('rate_limit', 10)
                if not self._check_rate_limit(user_id, rate_limit):
                    return {
                        'allowed': False,
                        'reason': f'超过速率限制：{rate_limit} 次/分钟',
                        'remaining_block_time': 0
                    }
        
        return {
            'allowed': True,
            'reason': '允许访问',
            'remaining_block_time': 0
        }
    
    def _allow_access(self, user_id: str):
        """允许访问"""
        # 移除可能的限制
        if user_id in self.blocked_users:
            del self.blocked_users[user_id]
    
    def _allow_with_monitor(self, user_id: str, policy: Dict):
        """允许访问但加强监控"""
        # 允许访问，但记录需要监控
        self._allow_access(user_id)
    
    def _apply_rate_limit(self, user_id: str, rate_limit: int):
        """应用速率限制"""
        if user_id not in self.rate_limit_tracking:
            self.rate_limit_tracking[user_id] = {
                'requests': [],
                'last_check': datetime.now()
            }
    
    def _block_user(self, user_id: str, duration_seconds: int):
        """阻断用户访问"""
        block_until = datetime.now() + timedelta(seconds=duration_seconds)
        self.blocked_users[user_id] = block_until
    
    def _check_rate_limit(self, user_id: str, rate_limit: int) -> bool:
        """检查是否超过速率限制"""
        if user_id not in self.rate_limit_tracking:
            self.rate_limit_tracking[user_id] = {
                'requests': [],
                'last_check': datetime.now()
            }
        
        now = datetime.now()
        tracking = self.rate_limit_tracking[user_id]
        
        # 清理1分钟前的请求记录
        one_minute_ago = now - timedelta(minutes=1)
        tracking['requests'] = [
            req_time for req_time in tracking['requests']
            if req_time > one_minute_ago
        ]
        
        # 检查当前请求数
        if len(tracking['requests']) >= rate_limit:
            return False
        
        # 记录当前请求
        tracking['requests'].append(now)
        tracking['last_check'] = now
        return True
    
    def get_user_policy_status(self, user_id: str) -> Optional[Dict]:
        """获取用户的策略状态"""
        if user_id in self.active_rules:
            return self.active_rules[user_id].copy()
        return None
    
    def remove_policy(self, user_id: str) -> bool:
        """移除用户的策略"""
        if user_id in self.active_rules:
            del self.active_rules[user_id]
        if user_id in self.rate_limit_tracking:
            del self.rate_limit_tracking[user_id]
        if user_id in self.blocked_users:
            del self.blocked_users[user_id]
        return True

