"""
FOFA API 集成模块
用于从 FOFA 获取资产
"""
import base64
import hashlib
import requests
from typing import List, Set
from utils.logger import setup_logger

logger = setup_logger(__name__)


class FofaSearcher:
    """FOFA 搜索器"""
    
    BASE_URL = "https://fofa.info/api/v1/search/all"
    
    def __init__(self, email: str, api_key: str):
        """
        初始化 FOFA 搜索器
        
        Args:
            email: FOFA 邮箱
            api_key: FOFA API Key
        """
        self.email = email
        self.api_key = api_key
    
    def search(self, search_syntax: str, size: int = 100) -> List[str]:
        """
        搜索资产
        
        Args:
            search_syntax: 搜索语法，如 'app="Weblogic"'
            size: 返回结果数量（最大10000）
        
        Returns:
            List[str]: IP 地址列表
        """
        if not self.email or not self.api_key:
            logger.warning("FOFA API 未配置，跳过资产拓展")
            return []
        
        try:
            # 生成查询参数
            query_base64 = base64.b64encode(search_syntax.encode()).decode()
            
            params = {
                'email': self.email,
                'key': self.api_key,
                'qbase64': query_base64,
                'size': min(size, 10000),  # FOFA API 限制
                'fields': 'ip,port,host'  # 返回字段
            }
            
            logger.info(f"[FOFA] 搜索语法: {search_syntax}")
            logger.info(f"[FOFA] 请求数量: {size}")
            
            response = requests.get(
                self.BASE_URL,
                params=params,
                timeout=30
            )
            
            if response.status_code != 200:
                logger.error(f"[FOFA] API 请求失败: {response.status_code}")
                return []
            
            data = response.json()
            
            if not data.get('error'):
                results = data.get('results', [])
                targets = self._parse_results(results)
                logger.info(f"[FOFA] 获取到 {len(targets)} 个目标")
                return targets
            else:
                logger.error(f"[FOFA] API 返回错误: {data.get('errmsg', 'Unknown error')}")
                return []
                
        except Exception as e:
            logger.error(f"[FOFA] 搜索异常: {e}")
            return []
    
    def _parse_results(self, results: List[List[str]]) -> List[str]:
        """
        解析 FOFA 返回结果
        
        Args:
            results: FOFA 返回的结果列表，格式为 [[ip, port, host], ...]
        
        Returns:
            List[str]: 去重后的目标列表（IP:PORT 或 IP）
        """
        targets = set()
        
        for result in results:
            if len(result) >= 2:
                ip = result[0].strip()
                port = result[1].strip()
                host = result[2].strip() if len(result) > 2 else ""
                
                # 优先使用 host，否则使用 IP
                if host:
                    target = f"{host}:{port}" if port else host
                else:
                    target = f"{ip}:{port}" if port else ip
                
                targets.add(target)
        
        # 清洗和去重
        cleaned_targets = []
        for target in targets:
            # 移除协议前缀
            if target.startswith('http://') or target.startswith('https://'):
                target = target.split('://', 1)[1]
            
            # 移除路径
            if '/' in target:
                target = target.split('/')[0]
            
            cleaned_targets.append(target)
        
        return list(set(cleaned_targets))  # 再次去重
    
    def _generate_signature(self, email: str, api_key: str, query: str) -> str:
        """
        生成 FOFA API 签名（部分 API 版本需要）
        
        Args:
            email: FOFA 邮箱
            api_key: API Key
            query: 查询语句
        
        Returns:
            str: 签名
        """
        sign_str = email + api_key + query
        return hashlib.md5(sign_str.encode()).hexdigest()

