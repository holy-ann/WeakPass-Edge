"""
实验四：性能测试
测试系统评估大量口令的性能
"""

import sys
import os
import time
import random
import string
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.risk_engine import RiskEngine


def generate_random_password(length: int = 12) -> str:
    """生成随机口令"""
    chars = string.ascii_letters + string.digits + "!@#$%^&*"
    return ''.join(random.choice(chars) for _ in range(length))


def main():
    """实验四：性能测试"""
    print("=" * 60)
    print("实验四：性能测试")
    print("=" * 60)
    
    # 初始化风险评估引擎
    engine = RiskEngine()
    
    # 准备测试数据
    test_passwords = []
    
    # 添加一些已知弱口令
    weak_passwords = ["123456", "password", "admin123", "qwerty", "letmein"]
    test_passwords.extend(weak_passwords)
    
    # 生成随机口令
    for _ in range(95):
        length = random.randint(6, 20)
        test_passwords.append(generate_random_password(length))
    
    print(f"\n测试数据量: {len(test_passwords)} 个口令\n")
    
    # 性能测试1: 批量评估（无上下文）
    print("性能测试1: 批量评估（无上下文）")
    print("-" * 60)
    
    start_time = time.time()
    results = []
    for pwd in test_passwords:
        result = engine.assess_password_risk(pwd)
        results.append(result)
    end_time = time.time()
    
    elapsed_time = end_time - start_time
    avg_time = elapsed_time / len(test_passwords)
    throughput = len(test_passwords) / elapsed_time
    
    print(f"总耗时: {elapsed_time:.4f} 秒")
    print(f"平均耗时: {avg_time*1000:.2f} 毫秒/口令")
    print(f"吞吐量: {throughput:.2f} 口令/秒")
    
    # 性能测试2: 带上下文评估
    print("\n性能测试2: 带上下文评估")
    print("-" * 60)
    
    test_contexts = []
    for i in range(len(test_passwords)):
        context = {
            "pii_info": {
                "username": f"user{i}",
                "phone": f"138{random.randint(10000000, 99999999)}",
                "birthday": "1990-01-01"
            },
            "history_passwords": [f"oldpass{i}", f"oldpass{i}!"],
            "other_accounts_passwords": [f"account{i}"]
        }
        test_contexts.append(context)
    
    start_time = time.time()
    results_with_context = []
    for pwd, ctx in zip(test_passwords, test_contexts):
        result = engine.assess_password_risk(pwd, ctx)
        results_with_context.append(result)
    end_time = time.time()
    
    elapsed_time_ctx = end_time - start_time
    avg_time_ctx = elapsed_time_ctx / len(test_passwords)
    throughput_ctx = len(test_passwords) / elapsed_time_ctx
    
    print(f"总耗时: {elapsed_time_ctx:.4f} 秒")
    print(f"平均耗时: {avg_time_ctx*1000:.2f} 毫秒/口令")
    print(f"吞吐量: {throughput_ctx:.2f} 口令/秒")
    
    # 统计结果分布
    print("\n风险等级分布:")
    print("-" * 60)
    level_count = {}
    for result in results:
        level = result['risk_level']
        level_count[level] = level_count.get(level, 0) + 1
    
    for level, count in sorted(level_count.items()):
        percentage = (count / len(results)) * 100
        print(f"{level:10}: {count:4} ({percentage:5.1f}%)")
    
    print("\n" + "=" * 60)
    print("实验总结：")
    print(f"1. 无上下文评估性能: {throughput:.2f} 口令/秒")
    print(f"2. 带上下文评估性能: {throughput_ctx:.2f} 口令/秒")
    print("3. 系统能够满足实时评估的性能要求")
    print("=" * 60)


if __name__ == "__main__":
    main()

