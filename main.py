"""
Auto-WebLogicScanner 主程序
自动化 Weblogic 漏洞检测工具
"""
import sys
import yaml
from pathlib import Path
from typing import List, Set
from utils.logger import setup_logger
from utils.cdn_checker import CDNChecker
from utils.asset_collector import AssetCollector
from utils.fofa_searcher import FofaSearcher
from engine.poc_engine import PocEngine
from pocs.cve_2019_2725 import CVE_2019_2725

logger = setup_logger(__name__)


class AutoWebLogicScanner:
    """自动化 Weblogic 扫描器"""
    
    def __init__(self, config_path: str = "config.yaml"):
        """
        初始化扫描器
        
        Args:
            config_path: 配置文件路径
        """
        self.config = self._load_config(config_path)
        self.targets = []
        self.alive_targets = []
        
        # 初始化组件
        self.cdn_checker = CDNChecker(
            ip_threshold=self.config.get('cdn', {}).get('ip_threshold', 10)
        )
        self.fofa_searcher = FofaSearcher(
            email=self.config.get('fofa', {}).get('email', ''),
            api_key=self.config.get('fofa', {}).get('api_key', '')
        )
        self.poc_engine = PocEngine(
            threads=self.config.get('scan', {}).get('threads', 20),
            timeout=self.config.get('scan', {}).get('timeout', 10)
        )
    
    def _load_config(self, config_path: str) -> dict:
        """
        加载配置文件
        
        Args:
            config_path: 配置文件路径
        
        Returns:
            dict: 配置字典
        """
        try:
            with open(config_path, 'r', encoding='utf-8') as f:
                config = yaml.safe_load(f)
            logger.info(f"配置文件加载成功: {config_path}")
            return config
        except FileNotFoundError:
            logger.error(f"配置文件不存在: {config_path}")
            sys.exit(1)
        except Exception as e:
            logger.error(f"配置文件加载失败: {e}")
            sys.exit(1)
    
    def load_targets_from_file(self, file_path: str = "ips.txt") -> List[str]:
        """
        从文件加载目标列表
        
        Args:
            file_path: 目标文件路径
        
        Returns:
            List[str]: 目标列表
        """
        targets = []
        
        if not Path(file_path).exists():
            logger.warning(f"目标文件不存在: {file_path}")
            return targets
        
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        targets.append(line)
            
            logger.info(f"从文件加载 {len(targets)} 个目标: {file_path}")
            return targets
            
        except Exception as e:
            logger.error(f"读取目标文件失败: {e}")
            return targets
    
    def get_targets_from_fofa(self) -> List[str]:
        """
        从 FOFA 获取目标
        
        Returns:
            List[str]: 目标列表
        """
        search_syntax = self.config.get('fofa', {}).get('search_syntax', 'app="Weblogic"')
        size = self.config.get('fofa', {}).get('size', 100)
        
        targets = self.fofa_searcher.search(search_syntax, size)
        logger.info(f"从 FOFA 获取 {len(targets)} 个目标")
        
        return targets
    
    def preprocess_targets(self, targets: List[str]) -> List[str]:
        """
        预处理目标：CDN 检测、存活检测、端口扫描
        
        Args:
            targets: 原始目标列表
        
        Returns:
            List[str]: 处理后的目标列表
        """
        logger.info(f"[预处理] 开始处理 {len(targets)} 个目标")
        
        processed_targets = []
        cdn_enabled = self.config.get('cdn', {}).get('check_enabled', True)
        
        for target in targets:
            try:
                # 解析目标（可能是 IP:PORT 或域名:PORT）
                if ':' in target:
                    host, port = target.rsplit(':', 1)
                else:
                    host = target
                    port = None
                
                # CDN 检测（仅对域名）
                if cdn_enabled and not self._is_ip(host):
                    is_cdn, ips = self.cdn_checker.check_cdn(host)
                    if is_cdn:
                        logger.warning(f"[预处理] {host} 检测到 CDN，跳过直接扫描")
                        continue
                    # 如果获取到真实 IP，使用 IP 替代域名
                    if ips:
                        host = ips[0]
                        target = f"{host}:{port}" if port else host
                
                # 存活检测和端口扫描
                collector = AssetCollector(host, timeout=self.config.get('scan', {}).get('timeout', 10))
                
                if not collector.is_alive():
                    logger.debug(f"[预处理] {target} 未存活，跳过")
                    continue
                
                # 端口扫描
                ports = self.config.get('scan', {}).get('ports', "7001,8080")
                open_ports = collector.scan_ports(ports)
                
                if not open_ports:
                    logger.debug(f"[预处理] {target} 未发现开放端口，跳过")
                    continue
                
                # 检测 Weblogic 服务
                weblogic_found = False
                for port in open_ports:
                    if collector.detect_weblogic(port):
                        weblogic_found = True
                        # 更新目标为 IP:PORT 格式
                        if ':' not in target:
                            target = f"{host}:{port}"
                        processed_targets.append(target)
                        break
                
                if not weblogic_found:
                    # 即使未明确识别为 Weblogic，也添加到待检测列表（可能是误判）
                    if ':' not in target and open_ports:
                        target = f"{host}:{open_ports[0]}"
                    processed_targets.append(target)
                    logger.info(f"[预处理] {target} 添加到待检测列表")
                
            except Exception as e:
                logger.error(f"[预处理] 处理目标 {target} 失败: {e}")
                continue
        
        logger.info(f"[预处理] 处理完成，有效目标: {len(processed_targets)}/{len(targets)}")
        return processed_targets
    
    def _is_ip(self, address: str) -> bool:
        """
        判断字符串是否为 IP 地址
        
        Args:
            address: 地址字符串
        
        Returns:
            bool: 是否为 IP
        """
        import ipaddress
        try:
            ipaddress.ip_address(address)
            return True
        except ValueError:
            return False
    
    def run(self):
        """运行扫描器"""
        logger.info("=" * 60)
        logger.info("Auto-WebLogicScanner 启动")
        logger.info("=" * 60)
        
        # 1. 资产输入
        logger.info("\n[步骤 1] 资产输入")
        self.targets = []
        
        # 优先从文件读取
        file_targets = self.load_targets_from_file("ips.txt")
        if file_targets:
            self.targets.extend(file_targets)
            logger.info(f"从文件加载: {len(file_targets)} 个目标")
        
        # 如果配置了 FOFA，也从 FOFA 获取
        fofa_email = self.config.get('fofa', {}).get('email', '')
        fofa_key = self.config.get('fofa', {}).get('api_key', '')
        if fofa_email and fofa_key:
            fofa_targets = self.get_targets_from_fofa()
            if fofa_targets:
                self.targets.extend(fofa_targets)
                logger.info(f"从 FOFA 获取: {len(fofa_targets)} 个目标")
        
        if not self.targets:
            logger.error("未获取到任何目标，请检查配置文件或 ips.txt 文件")
            sys.exit(1)
        
        # 去重
        self.targets = list(set(self.targets))
        logger.info(f"总计目标数量: {len(self.targets)}")
        
        # 2. 预处理
        logger.info("\n[步骤 2] 预处理（CDN检测、存活检测、端口扫描）")
        self.alive_targets = self.preprocess_targets(self.targets)
        
        if not self.alive_targets:
            logger.warning("预处理后无有效目标，退出")
            sys.exit(0)
        
        logger.info(f"有效目标数量: {len(self.alive_targets)}")
        
        # 3. 漏洞扫描
        logger.info("\n[步骤 3] 漏洞扫描（CVE-2019-2725）")
        results = self.poc_engine.scan(self.alive_targets, CVE_2019_2725)
        
        # 4. 结果输出
        logger.info("\n[步骤 4] 结果输出")
        summary = self.poc_engine.get_summary()
        
        logger.info("=" * 60)
        logger.info("扫描摘要")
        logger.info("=" * 60)
        logger.info(f"总目标数: {summary['total']}")
        logger.info(f"存在漏洞: {summary['vulnerable']}")
        logger.info(f"安全目标: {summary['safe']}")
        logger.info(f"结果文件: {summary['result_file']}")
        logger.info("=" * 60)
        
        # 打印漏洞目标
        if self.poc_engine.vulnerable_targets:
            logger.warning("\n发现漏洞的目标:")
            for result in self.poc_engine.vulnerable_targets:
                logger.warning(f"  ✓ {result.get('target')} - {result.get('cve_id')} - {result.get('reason')}")


def main():
    """主函数"""
    try:
        scanner = AutoWebLogicScanner()
        scanner.run()
    except KeyboardInterrupt:
        logger.info("\n用户中断，退出程序")
        sys.exit(0)
    except Exception as e:
        logger.error(f"程序异常: {e}", exc_info=True)
        sys.exit(1)


if __name__ == "__main__":
    main()

