"""
演示脚本：快速展示口令风险评估与防火墙联动系统的核心功能
适合用于快速演示和教学
"""

import sys
import os
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from core.risk_engine import RiskEngine
from firewall.policy_mapper import PolicyMapper
from firewall.fw_controller import FirewallController


def print_separator(char="=", length=70):
    """打印分隔线"""
    print(char * length)


def print_section(title):
    """打印章节标题"""
    print("\n")
    print_separator()
    print(f"  {title}")
    print_separator()


def demo_basic_assessment():
    """演示1：基础口令评估"""
    print_section("演示1：基础口令评估")
    
    engine = RiskEngine()
    
    passwords = [
        "123456",           # 极弱
        "Password123",      # 中等
        "Kx9#mP2$vL8@nQ5"  # 强
    ]
    
    print("\n评估以下口令的风险等级：\n")
    
    for pwd in passwords:
        result = engine.assess_password_risk(pwd)
        
        print(f"口令: {result['password']}")
        print(f"  ├─ 综合评分: {result['total_score']}/100")
        print(f"  ├─ 风险等级: {result['risk_level']} ({result['risk_description']})")
        print(f"  └─ 各维度评分:")
        print(f"      ├─ 结构: {result['structure_score']}/100")
        print(f"      ├─ PII:  {result['pii_score']}/100")
        print(f"      ├─ 泄露: {result['leakage_score']}/100")
        print(f"      └─ 重用: {result['reuse_score']}/100")
        print()


def demo_pii_detection():
    """演示2：PII检测"""
    print_section("演示2：PII（个人信息）检测")
    
    engine = RiskEngine()
    
    scenarios = [
        {
            "name": "包含用户名的口令",
            "password": "zhangsan123",
            "context": {
                "pii_info": {"username": "zhangsan"}
            }
        },
        {
            "name": "包含生日的口令",
            "password": "19900101abc",
            "context": {
                "pii_info": {"birthday": "1990-01-01"}
            }
        },
        {
            "name": "包含手机号的口令",
            "password": "13812345678",
            "context": {
                "pii_info": {"phone": "13812345678"}
            }
        }
    ]
    
    for scenario in scenarios:
        print(f"\n场景: {scenario['name']}")
        result = engine.assess_password_risk(scenario['password'], scenario['context'])
        
        print(f"  口令: {result['password']}")
        print(f"  PII风险分: {result['pii_score']}/100")
        print(f"  {result['details']['pii']['comment']}")


def demo_leakage_detection():
    """演示3：泄露库检测"""
    print_section("演示3：泄露库检测")
    
    engine = RiskEngine()
    
    passwords = [
        "password",      # 在泄露库中
        "123456",        # 在泄露库中
        "MyUnique2024"   # 不在泄露库中
    ]
    
    print("\n检测口令是否在泄露库中：\n")
    
    for pwd in passwords:
        result = engine.assess_password_risk(pwd)
        
        print(f"口令: {result['password']}")
        print(f"  泄露风险分: {result['leakage_score']}/100")
        print(f"  {result['details']['leakage']['comment']}")
        print()


def demo_firewall_linkage():
    """演示4：防火墙联动"""
    print_section("演示4：防火墙策略联动")
    
    engine = RiskEngine()
    policy_mapper = PolicyMapper()
    fw_controller = FirewallController()
    
    scenarios = [
        {
            "user_id": "user001",
            "password": "123456",
            "context": {},
            "description": "极弱口令"
        },
        {
            "user_id": "user002",
            "password": "Password123",
            "context": {},
            "description": "中等强度口令"
        },
        {
            "user_id": "user003",
            "password": "Kx9#mP2$vL8@nQ5",
            "context": {},
            "description": "强口令"
        }
    ]
    
    print("\n完整流程：风险评估 → 策略映射 → 防火墙执行\n")
    
    for scenario in scenarios:
        print(f"\n用户: {scenario['user_id']} ({scenario['description']})")
        print("-" * 70)
        
        # 1. 风险评估
        risk_result = engine.assess_password_risk(
            scenario['password'], 
            scenario['context']
        )
        print(f"1. 风险评估:")
        print(f"   评分: {risk_result['total_score']}/100")
        print(f"   等级: {risk_result['risk_level']} - {risk_result['risk_description']}")
        
        # 2. 策略映射
        policy = policy_mapper.map_risk_to_policy(risk_result['risk_level'])
        print(f"\n2. 策略映射:")
        print(f"   动作: {policy['action']}")
        print(f"   描述: {policy['description']}")
        if policy.get('rate_limit') is not None:
            print(f"   速率限制: {policy['rate_limit']} 次/分钟")
        
        # 3. 应用策略
        fw_result = fw_controller.apply_firewall_policy(
            scenario['user_id'], 
            policy, 
            risk_result
        )
        print(f"\n3. 策略执行:")
        print(f"   {fw_result['message']}")
        
        # 4. 访问检查
        access = fw_controller.check_access(scenario['user_id'])
        status = "✓ 允许" if access['allowed'] else "✗ 拒绝"
        print(f"\n4. 访问控制:")
        print(f"   {status}: {access['reason']}")


def demo_interactive():
    """演示5：交互式评估"""
    print_section("演示5：交互式口令评估")
    
    engine = RiskEngine()
    
    print("\n请输入要评估的口令（输入 'exit' 退出）:\n")
    
    while True:
        password = input("口令: ").strip()
        
        if password.lower() == 'exit':
            print("\n退出交互模式")
            break
        
        if not password:
            print("请输入有效口令\n")
            continue
        
        print("\n正在评估...")
        result = engine.assess_password_risk(password)
        
        print(f"\n评估结果:")
        print(f"  综合评分: {result['total_score']}/100")
        print(f"  风险等级: {result['risk_level']} - {result['risk_description']}")
        print(f"\n各维度评分:")
        print(f"  结构风险: {result['structure_score']}/100 - {result['details']['structure']['comment']}")
        print(f"  PII风险:  {result['pii_score']}/100 - {result['details']['pii']['comment']}")
        print(f"  泄露风险: {result['leakage_score']}/100 - {result['details']['leakage']['comment']}")
        print(f"  重用风险: {result['reuse_score']}/100 - {result['details']['reuse']['comment']}")
        print()


def main():
    """主函数"""
    print_separator()
    print("  口令风险评估与防火墙联动系统 - 演示程序")
    print_separator()
    
    print("\n本演示包含以下内容：")
    print("  1. 基础口令评估 - 展示不同强度口令的风险评分")
    print("  2. PII检测 - 演示个人信息检测功能")
    print("  3. 泄露库检测 - 演示泄露口令识别")
    print("  4. 防火墙联动 - 完整的风险评估到策略执行流程")
    print("  5. 交互式评估 - 自定义口令评估")
    
    demos = {
        "1": ("基础口令评估", demo_basic_assessment),
        "2": ("PII检测", demo_pii_detection),
        "3": ("泄露库检测", demo_leakage_detection),
        "4": ("防火墙联动", demo_firewall_linkage),
        "5": ("交互式评估", demo_interactive),
        "all": ("全部演示", None)
    }
    
    print("\n请选择要运行的演示:")
    for key, (name, _) in demos.items():
        print(f"  {key}. {name}")
    print("  all. 运行全部演示")
    print("  q. 退出")
    
    choice = input("\n请输入选项: ").strip().lower()
    
    if choice == 'q':
        print("\n退出程序")
        return
    
    if choice == 'all':
        # 运行所有演示（除了交互式）
        demo_basic_assessment()
        demo_pii_detection()
        demo_leakage_detection()
        demo_firewall_linkage()
        
        print_section("演示完成")
        print("\n如需交互式评估，请运行: python demo.py 并选择选项5")
    
    elif choice in demos:
        name, func = demos[choice]
        if func:
            func()
            print_section("演示完成")
        else:
            print("无效选项")
    else:
        print("无效选项，退出程序")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n程序被用户中断")
    except Exception as e:
        print(f"\n发生错误: {e}")
        import traceback
        traceback.print_exc()

