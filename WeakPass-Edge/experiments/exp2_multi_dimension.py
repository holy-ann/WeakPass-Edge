"""
实验二：多维协同评估
展示四维评估器的协同工作效果
"""

import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.risk_engine import RiskEngine


def main():
    """实验二：多维协同评估"""
    print("=" * 60)
    print("实验二：多维协同评估")
    print("=" * 60)
    
    # 初始化风险评估引擎
    engine = RiskEngine()
    
    # 测试用例：展示不同维度的风险
    test_cases = [
        {
            "name": "案例1：纯结构弱口令",
            "password": "123456",
            "context": {}
        },
        {
            "name": "案例2：包含PII的口令",
            "password": "zhang2024",
            "context": {
                "pii_info": {
                    "username": "zhang",
                    "birthday": "2024-01-01"
                }
            }
        },
        {
            "name": "案例3：泄露库中的口令",
            "password": "password",
            "context": {}
        },
        {
            "name": "案例4：重用历史口令",
            "password": "OldPass123",
            "context": {
                "history_passwords": ["OldPass123", "OldPass123!"]
            }
        },
        {
            "name": "案例5：多维度高风险",
            "password": "admin123",
            "context": {
                "pii_info": {"username": "admin"},
                "history_passwords": ["admin"]
            }
        },
        {
            "name": "案例6：强口令",
            "password": "Kx9#mP2$vL8@nQ5",
            "context": {}
        }
    ]
    
    print("\n多维协同评估结果：\n")
    
    for i, case in enumerate(test_cases, 1):
        print(f"\n{case['name']}")
        print("-" * 60)
        
        result = engine.assess_password_risk(case['password'], case['context'])
        
        print(f"口令: {result['password']}")
        print(f"结构风险: {result['structure_score']}/100 - {result['details']['structure']['comment']}")
        print(f"PII风险: {result['pii_score']}/100 - {result['details']['pii']['comment']}")
        print(f"泄露风险: {result['leakage_score']}/100 - {result['details']['leakage']['comment']}")
        print(f"重用风险: {result['reuse_score']}/100 - {result['details']['reuse']['comment']}")
        print(f"\n综合评分: {result['total_score']}/100")
        print(f"风险等级: {result['risk_level']} - {result['risk_description']}")
    
    print("\n" + "=" * 60)
    print("实验总结：")
    print("1. 四维评估器能够从不同角度识别风险")
    print("2. 高风险维度可以主导最终评分")
    print("3. 多维度协同提高了风险评估的准确性")
    print("=" * 60)


if __name__ == "__main__":
    main()

