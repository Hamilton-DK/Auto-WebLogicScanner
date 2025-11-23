"""
POC 检测引擎
实现批量并发检测
"""
import os
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Optional
from pathlib import Path
from utils.logger import setup_logger

logger = setup_logger(__name__)


class PocEngine:
    """POC 检测引擎"""
    
    def __init__(self, threads: int = 20, timeout: int = 10):
        """
        初始化 POC 引擎
        
        Args:
            threads: 并发线程数
            timeout: 请求超时时间
        """
        self.threads = threads
        self.timeout = timeout
        self.results = []
        self.vulnerable_targets = []
        self.result_file = "result_vuln.txt"
    
    def scan(self, targets: List[str], poc_class) -> List[Dict]:
        """
        批量扫描目标
        
        Args:
            targets: 目标列表
            poc_class: POC 类（继承自 BasePoc）
        
        Returns:
            List[Dict]: 扫描结果列表
        """
        logger.info(f"[引擎] 开始批量扫描，目标数量: {len(targets)}, 线程数: {self.threads}")
        
        self.results = []
        self.vulnerable_targets = []
        
        # 创建结果文件
        result_path = Path(self.result_file)
        if result_path.exists():
            result_path.unlink()  # 删除旧文件
        
        # 使用线程池并发执行
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            # 提交所有任务
            future_to_target = {
                executor.submit(self._scan_single, target, poc_class): target
                for target in targets
            }
            
            # 处理完成的任务
            completed = 0
            for future in as_completed(future_to_target):
                target = future_to_target[future]
                completed += 1
                
                try:
                    result = future.result()
                    if result:
                        self.results.append(result)
                        if result.get('vulnerable'):
                            self.vulnerable_targets.append(result)
                            self._save_result(result)
                except Exception as e:
                    logger.error(f"[引擎] 扫描 {target} 时发生异常: {e}")
                
                # 显示进度
                if completed % 10 == 0 or completed == len(targets):
                    logger.info(f"[引擎] 进度: {completed}/{len(targets)} ({completed*100//len(targets)}%)")
        
        logger.info(f"[引擎] 扫描完成！发现漏洞: {len(self.vulnerable_targets)}/{len(targets)}")
        
        return self.results
    
    def _scan_single(self, target: str, poc_class) -> Optional[Dict]:
        """
        扫描单个目标
        
        Args:
            target: 目标地址
            poc_class: POC 类
        
        Returns:
            Optional[Dict]: 扫描结果
        """
        try:
            # 实例化 POC
            poc = poc_class(target, self.timeout)
            
            # 执行验证
            is_vulnerable, info = poc.verify()
            
            return info
            
        except Exception as e:
            logger.error(f"[引擎] 扫描 {target} 失败: {e}")
            return None
    
    def _save_result(self, result: Dict):
        """
        保存漏洞结果到文件
        
        Args:
            result: 扫描结果
        """
        try:
            with open(self.result_file, 'a', encoding='utf-8') as f:
                target = result.get('target', 'N/A')
                cve_id = result.get('cve_id', 'N/A')
                reason = result.get('reason', 'N/A')
                f.write(f"{target} | {cve_id} | {reason}\n")
        except Exception as e:
            logger.error(f"保存结果失败: {e}")
    
    def get_summary(self) -> Dict:
        """
        获取扫描摘要
        
        Returns:
            Dict: 摘要信息
        """
        return {
            "total": len(self.results),
            "vulnerable": len(self.vulnerable_targets),
            "safe": len(self.results) - len(self.vulnerable_targets),
            "result_file": self.result_file
        }

