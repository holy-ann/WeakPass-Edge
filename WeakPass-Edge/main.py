"""
主入口文件：模拟一次完整登录请求
从"输入口令"到"防火墙动作"的闭环演示
"""

import sys
import os
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from core.risk_engine import RiskEngine
from firewall.policy_mapper import PolicyMapper
from firewall.fw_controller import FirewallController
from utils.logger import setup_logger


def main():
    """主程序：完整的口令风险评估与防火墙联动流程"""
    
    # 设置日志
    logger = setup_logger("PasswordRiskFW", level="INFO")
    logger.info("=" * 70)
    logger.info("口令风险评估与防火墙联动系统")
    logger.info("=" * 70)
    
    # 初始化组件
    logger.info("初始化系统组件...")
    engine = RiskEngine()
    policy_mapper = PolicyMapper()
    fw_controller = FirewallController()
    logger.info("系统初始化完成")
    
    print("\n" + "=" * 70)
    print("口令风险评估与防火墙联动系统演示")
    print("=" * 70)
    
    # 模拟登录场景
    scenarios = [
        {
            "user_id": "alice",
            "username": "alice",
            "password": "123456",
            "pii_info": {
                "username": "alice",
                "phone": "13812345678",
                "birthday": "1990-01-01",
                "email": "alice@example.com"
            },
            "history_passwords": ["password", "123456"]
        },
        {
            "user_id": "bob",
            "username": "bob",
            "password": "MyP@ssw0rd2024",
            "pii_info": {
                "username": "bob",
                "phone": "13987654321",
                "birthday": "1995-06-15"
            },
            "history_passwords": []
        },
        {
            "user_id": "charlie",
            "username": "charlie",
            "password": "admin123",
            "pii_info": {
                "username": "admin",
                "phone": "13711111111"
            },
            "history_passwords": ["admin", "admin123"]
        }
    ]
    
    for i, scenario in enumerate(scenarios, 1):
        print(f"\n{'='*70}")
        print(f"场景 {i}: 用户 {scenario['user_id']} 登录")
        print(f"{'='*70}")
        
        user_id = scenario['user_id']
        password = scenario['password']
        user_context = {
            "pii_info": scenario.get('pii_info', {}),
            "history_passwords": scenario.get('history_passwords', []),
            "other_accounts_passwords": []
        }
        
        logger.info(f"用户 {user_id} 尝试登录，口令: {password[:2]}***")
        
        # 步骤1: 口令风险评估
        print("\n[步骤1] 口令风险评估")
        print("-" * 70)
        risk_result = engine.assess_password_risk(password, user_context)
        
        print(f"口令: {risk_result['password']}")
        print(f"\n四维评估结果:")
        print(f"  结构风险: {risk_result['structure_score']}/100")
        print(f"  PII风险:  {risk_result['pii_score']}/100")
        print(f"  泄露风险: {risk_result['leakage_score']}/100")
        print(f"  重用风险: {risk_result['reuse_score']}/100")
        print(f"\n综合评分: {risk_result['total_score']}/100")
        print(f"风险等级: {risk_result['risk_level']} - {risk_result['risk_description']}")
        
        logger.info(f"风险评估完成 - 等级: {risk_result['risk_level']}, 评分: {risk_result['total_score']}")
        
        # 步骤2: 防火墙策略映射
        print("\n[步骤2] 防火墙策略映射")
        print("-" * 70)
        policy = policy_mapper.map_risk_to_policy(risk_result['risk_level'])
        
        print(f"风险等级: {risk_result['risk_level']}")
        print(f"映射策略:")
        print(f"  动作: {policy['action']}")
        print(f"  描述: {policy['description']}")
        if policy.get('rate_limit') is not None:
            print(f"  速率限制: {policy['rate_limit']} 次/分钟")
        if policy.get('block_duration'):
            print(f"  阻断时长: {policy['block_duration']} 秒")
        print(f"  日志级别: {policy['log_level']}")
        
        logger.info(f"策略映射完成 - 动作: {policy['action']}")
        
        # 步骤3: 应用防火墙策略
        print("\n[步骤3] 应用防火墙策略")
        print("-" * 70)
        fw_result = fw_controller.apply_firewall_policy(user_id, policy, risk_result)
        
        if fw_result['success']:
            print(f"✓ {fw_result['message']}")
            logger.info(f"策略应用成功 - {fw_result['message']}")
        else:
            print(f"✗ {fw_result['message']}")
            logger.error(f"策略应用失败 - {fw_result['message']}")
        
        # 步骤4: 验证访问控制
        print("\n[步骤4] 访问控制验证")
        print("-" * 70)
        access_check = fw_controller.check_access(user_id)
        
        if access_check['allowed']:
            print(f"✓ 允许访问: {access_check['reason']}")
            logger.info(f"访问检查 - 允许访问")
        else:
            print(f"✗ 拒绝访问: {access_check['reason']}")
            if access_check.get('remaining_block_time', 0) > 0:
                print(f"  剩余阻断时间: {access_check['remaining_block_time']} 秒")
            logger.warning(f"访问检查 - 拒绝访问: {access_check['reason']}")
        
        # 输出评估详情
        print("\n[评估详情]")
        print("-" * 70)
        for dimension, details in risk_result['details'].items():
            print(f"{dimension.upper()}: {details['comment']}")
    
    print("\n" + "=" * 70)
    print("演示完成")
    print("=" * 70)
    logger.info("系统演示完成")


if __name__ == "__main__":
    main()

