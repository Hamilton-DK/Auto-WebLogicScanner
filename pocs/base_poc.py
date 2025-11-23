"""
POC 基类
所有漏洞验证脚本必须继承此类
"""
from abc import ABC, abstractmethod
from typing import Dict, Optional, Tuple
from utils.logger import setup_logger

logger = setup_logger(__name__)


class BasePoc(ABC):
    """POC 基类"""
    
    def __init__(self, target: str, timeout: int = 10):
        """
        初始化 POC
        
        Args:
            target: 目标地址（IP:PORT 或域名:PORT）
            timeout: 请求超时时间（秒）
        """
        self.target = target
        self.timeout = timeout
        self.vulnerable = False
        self.info = {}
    
    @abstractmethod
    def verify(self) -> Tuple[bool, Dict]:
        """
        验证漏洞是否存在
        
        Returns:
            Tuple[bool, Dict]: (是否漏洞, 详细信息)
        """
        pass
    
    @abstractmethod
    def generate_payload(self) -> str:
        """
        生成攻击载荷
        
        Returns:
            str: 载荷内容
        """
        pass
    
    def _get_url(self, path: str = "", use_https: bool = False) -> str:
        """
        构建完整的 URL
        
        Args:
            path: 路径
            use_https: 是否使用 HTTPS
        
        Returns:
            str: 完整 URL
        """
        protocol = "https" if use_https else "http"
        
        # 处理目标格式
        if "://" in self.target:
            # 如果目标已包含协议，直接使用
            base_url = self.target
        else:
            # 添加协议
            base_url = f"{protocol}://{self.target}"
        
        # 添加路径
        if path:
            if not path.startswith('/'):
                path = '/' + path
            base_url += path
        
        return base_url
    
    def _send_request(self, method: str = "GET", path: str = "", 
                     data: Optional[str] = None, headers: Optional[Dict] = None,
                     use_https: bool = False) -> Optional[object]:
        """
        发送 HTTP 请求
        
        Args:
            method: HTTP 方法
            path: 请求路径
            data: 请求体数据
            headers: 请求头
            use_https: 是否使用 HTTPS
        
        Returns:
            Optional[requests.Response]: 响应对象
        """
        try:
            import requests
            from requests.adapters import HTTPAdapter
            from urllib3.util.retry import Retry
            import urllib3
            
            # 禁用 SSL 警告
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
            
            url = self._get_url(path, use_https)
            
            session = requests.Session()
            
            # 设置重试策略
            retry_strategy = Retry(
                total=2,
                backoff_factor=1,
                status_forcelist=[429, 500, 502, 503, 504]
            )
            adapter = HTTPAdapter(max_retries=retry_strategy)
            session.mount("http://", adapter)
            session.mount("https://", adapter)
            
            # 默认请求头
            default_headers = {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
                'Accept': '*/*',
                'Connection': 'close'
            }
            
            if headers:
                default_headers.update(headers)
            
            # 发送请求
            if method.upper() == "GET":
                response = session.get(
                    url,
                    headers=default_headers,
                    timeout=self.timeout,
                    verify=False,
                    allow_redirects=True
                )
            elif method.upper() == "POST":
                response = session.post(
                    url,
                    data=data,
                    headers=default_headers,
                    timeout=self.timeout,
                    verify=False,
                    allow_redirects=True
                )
            else:
                logger.warning(f"不支持的 HTTP 方法: {method}")
                return None
            
            return response
            
        except Exception as e:
            logger.debug(f"请求发送失败 {self.target}: {e}")
            return None

