# 口令风险评估与防火墙联动系统

基于四维评估的口令风险评估系统，实现风险评估结果与防火墙策略的自动联动。

## 项目结构

```
PasswordRisk-FW-System/
│
├── config/              # 配置文件目录
│   ├── system_config.yaml
│   ├── risk_threshold.yaml
│   └── firewall_policy.yaml
│
├── core/                # 核心模块
│   ├── risk_engine.py      # 风险评估引擎
│   ├── score_fusion.py     # 评分融合
│   └── risk_level.py       # 风险分级
│
├── evaluators/          # 四维评估器
│   ├── structure_eval.py   # 结构评估
│   ├── pii_eval.py         # PII评估
│   ├── leakage_eval.py     # 泄露评估
│   └── reuse_eval.py       # 重用评估
│
├── firewall/            # 防火墙模块
│   ├── policy_mapper.py    # 策略映射
│   └── fw_controller.py    # 防火墙控制器
│
├── data/                # 数据文件
│   ├── leaked_passwords.txt
│   └── pii_samples.json
│
├── experiments/         # 实验脚本
│   ├── exp1_risk_compare.py
│   ├── exp2_multi_dimension.py
│   ├── exp3_policy_linkage.py
│   └── exp4_performance.py
│
├── utils/               # 工具模块
│   ├── password_utils.py
│   └── logger.py
│
├── main.py              # 主入口
└── requirements.txt     # 依赖包
```

## 快速开始

### 1. 安装依赖

```bash
pip install -r requirements.txt
```

### 2. 运行主程序

```bash
python main.py
```

### 3. 运行实验

```bash
# 实验一：弱口令评分对比
python experiments/exp1_risk_compare.py

# 实验二：多维协同评估
python experiments/exp2_multi_dimension.py

# 实验三：策略联动
python experiments/exp3_policy_linkage.py

# 实验四：性能测试
python experiments/exp4_performance.py
```

## 系统特性

### 四维评估体系

1. **结构评估**：评估口令长度、字符集、模式复杂度
2. **PII评估**：检测是否包含个人信息（用户名、手机号、生日等）
3. **泄露评估**：检测是否出现在已泄露口令库中
4. **重用评估**：检测是否与历史口令或其他账户重用

### 风险分级

- **低风险** (0-30分)：允许访问
- **中风险** (31-60分)：允许访问但加强监控
- **高风险** (61-80分)：限制访问速率
- **极高风险** (81-100分)：阻断访问

### 防火墙联动

风险评估结果自动触发对应的防火墙策略，实现动态安全防护。

## 配置说明

系统配置通过YAML文件管理，支持动态调整：

- `config/risk_threshold.yaml`：风险阈值和权重配置
- `config/firewall_policy.yaml`：防火墙策略映射配置
- `config/system_config.yaml`：系统基本配置

## 使用示例

```python
from core.risk_engine import RiskEngine
from firewall.policy_mapper import PolicyMapper
from firewall.fw_controller import FirewallController

# 初始化
engine = RiskEngine()
policy_mapper = PolicyMapper()
fw_controller = FirewallController()

# 评估口令
user_context = {
    "pii_info": {"username": "alice", "phone": "13812345678"},
    "history_passwords": ["password"]
}
result = engine.assess_password_risk("123456", user_context)

# 映射策略
policy = policy_mapper.map_risk_to_policy(result['risk_level'])

# 应用策略
fw_controller.apply_firewall_policy("user001", policy, result)
```

## 注意事项

1. 泄露口令库文件 `data/leaked_passwords.txt` 可根据需要扩充
2. 配置文件修改后需重启系统生效
3. 防火墙控制器为模拟实现，生产环境需对接真实防火墙设备

## 许可证

本项目仅供学习和研究使用。

