"""
实验三：策略联动
展示风险评估结果如何触发防火墙策略
"""

import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.risk_engine import RiskEngine
from firewall.policy_mapper import PolicyMapper
from firewall.fw_controller import FirewallController


def main():
    """实验三：策略联动"""
    print("=" * 60)
    print("实验三：策略联动")
    print("=" * 60)
    
    # 初始化组件
    engine = RiskEngine()
    policy_mapper = PolicyMapper()
    fw_controller = FirewallController()
    
    # 测试用例：不同风险等级的口令
    test_cases = [
        {
            "user_id": "user001",
            "password": "Kx9#mP2$vL8@nQ5",
            "context": {},
            "description": "强口令 -> 低风险"
        },
        {
            "user_id": "user002",
            "password": "Password123",
            "context": {},
            "description": "中等强度 -> 中风险"
        },
        {
            "user_id": "user003",
            "password": "admin123",
            "context": {
                "pii_info": {"username": "admin"}
            },
            "description": "弱口令+PII -> 高风险"
        },
        {
            "user_id": "user004",
            "password": "123456",
            "context": {},
            "description": "极弱口令 -> 极高风险"
        }
    ]
    
    print("\n策略联动演示：\n")
    
    for case in test_cases:
        print(f"\n{'='*60}")
        print(f"用户: {case['user_id']}")
        print(f"场景: {case['description']}")
        print("-" * 60)
        
        # 1. 评估口令风险
        risk_result = engine.assess_password_risk(case['password'], case['context'])
        print(f"口令评估结果:")
        print(f"  综合评分: {risk_result['total_score']}/100")
        print(f"  风险等级: {risk_result['risk_level']} - {risk_result['risk_description']}")
        
        # 2. 映射防火墙策略
        policy = policy_mapper.map_risk_to_policy(risk_result['risk_level'])
        print(f"\n防火墙策略映射:")
        print(f"  动作: {policy['action']}")
        print(f"  描述: {policy['description']}")
        if policy.get('rate_limit') is not None:
            print(f"  速率限制: {policy['rate_limit']} 次/分钟")
        if policy.get('block_duration'):
            print(f"  阻断时长: {policy['block_duration']} 秒")
        
        # 3. 应用防火墙策略
        fw_result = fw_controller.apply_firewall_policy(
            case['user_id'], policy, risk_result
        )
        print(f"\n策略执行结果:")
        print(f"  成功: {fw_result['success']}")
        print(f"  消息: {fw_result['message']}")
        
        # 4. 验证访问控制
        access_check = fw_controller.check_access(case['user_id'])
        print(f"\n访问检查:")
        print(f"  允许访问: {access_check['allowed']}")
        print(f"  原因: {access_check['reason']}")
    
    print("\n" + "=" * 60)
    print("实验总结：")
    print("1. 风险评估结果自动触发对应的防火墙策略")
    print("2. 风险等级与防火墙动作一一对应")
    print("3. 实现了风险评估与网络安全防护的联动")
    print("=" * 60)


if __name__ == "__main__":
    main()

