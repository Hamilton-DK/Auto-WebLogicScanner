"""
资产收集模块
实现端口扫描和服务探测
"""
import nmap
import socket
from typing import List, Dict, Optional
from utils.logger import setup_logger

logger = setup_logger(__name__)


class AssetCollector:
    """资产收集器"""
    
    def __init__(self, target: str, timeout: int = 10):
        """
        初始化资产收集器
        
        Args:
            target: 目标 IP 或域名
            timeout: 超时时间（秒）
        """
        self.target = target
        self.timeout = timeout
        self.nm = None
        
        try:
            self.nm = nmap.PortScanner()
        except Exception as e:
            logger.error(f"初始化 nmap 失败: {e}")
    
    def scan_ports(self, ports: str = "7001,8080") -> List[int]:
        """
        扫描指定端口
        
        Args:
            ports: 端口列表，逗号分隔，如 "7001,8080"
        
        Returns:
            List[int]: 开放的端口列表
        """
        if not self.nm:
            logger.warning("nmap 未初始化，使用简单 Socket 连接检测")
            return self._simple_port_check(ports)
        
        open_ports = []
        
        try:
            logger.info(f"[端口扫描] 开始扫描 {self.target}:{ports}")
            
            # 使用 TCP 连接扫描（兼容 Windows，SYN 扫描需要 root 权限）
            # -sT: TCP 连接扫描
            # -n: 不进行 DNS 解析
            # --max-retries: 最大重试次数
            # --host-timeout: 主机超时时间
            self.nm.scan(
                self.target,
                ports,
                arguments='-n -sT --max-retries 2 --host-timeout 30s'
            )
            
            if self.target in self.nm.all_hosts():
                for proto in self.nm[self.target].all_protocols():
                    ports_info = self.nm[self.target][proto]
                    for port in ports_info.keys():
                        state = ports_info[port]['state']
                        if state == 'open':
                            open_ports.append(port)
                            logger.info(f"[端口扫描] {self.target}:{port} 开放 ({state})")
            
            if not open_ports:
                logger.info(f"[端口扫描] {self.target} 未发现开放端口")
                
        except nmap.PortScannerError as e:
            logger.error(f"nmap 扫描错误 {self.target}: {e}")
            # 降级到简单检测
            return self._simple_port_check(ports)
        except Exception as e:
            logger.error(f"端口扫描异常 {self.target}: {e}")
            return self._simple_port_check(ports)
        
        return open_ports
    
    def _simple_port_check(self, ports: str) -> List[int]:
        """
        简单的端口检测（Socket 连接）
        
        Args:
            ports: 端口列表，逗号分隔
        
        Returns:
            List[int]: 开放的端口列表
        """
        open_ports = []
        port_list = [int(p.strip()) for p in ports.split(',') if p.strip().isdigit()]
        
        for port in port_list:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(self.timeout)
                result = sock.connect_ex((self.target, port))
                sock.close()
                
                if result == 0:
                    open_ports.append(port)
                    logger.info(f"[端口检测] {self.target}:{port} 开放")
            except Exception as e:
                logger.debug(f"端口检测失败 {self.target}:{port} - {e}")
        
        return open_ports
    
    def is_alive(self) -> bool:
        """
        检测目标是否存活
        
        Returns:
            bool: 是否存活
        """
        try:
            if self.nm:
                # 使用 ping 扫描
                self.nm.scan(self.target, arguments='-n -sP -PE')
                return self.target in self.nm.all_hosts()
            else:
                # 简单检测：尝试连接常见端口
                test_ports = [80, 443, 7001, 8080]
                for port in test_ports:
                    try:
                        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                        sock.settimeout(3)
                        result = sock.connect_ex((self.target, port))
                        sock.close()
                        if result == 0:
                            return True
                    except:
                        continue
                return False
        except Exception as e:
            logger.debug(f"存活检测失败 {self.target}: {e}")
            return False
    
    def detect_weblogic(self, port: int = 7001) -> bool:
        """
        检测指定端口是否运行 Weblogic 服务
        
        Args:
            port: 端口号
        
        Returns:
            bool: 是否运行 Weblogic
        """
        try:
            import requests
            from requests.adapters import HTTPAdapter
            from urllib3.util.retry import Retry
            
            url = f"http://{self.target}:{port}"
            
            session = requests.Session()
            retry_strategy = Retry(
                total=2,
                backoff_factor=1,
                status_forcelist=[429, 500, 502, 503, 504]
            )
            adapter = HTTPAdapter(max_retries=retry_strategy)
            session.mount("http://", adapter)
            session.mount("https://", adapter)
            
            response = session.get(
                url,
                timeout=self.timeout,
                verify=False,
                allow_redirects=True
            )
            
            # 检查响应头或内容中是否包含 Weblogic 特征
            weblogic_indicators = [
                'weblogic',
                'WebLogic',
                'Oracle WebLogic',
                'bea',
                'BEA'
            ]
            
            headers_str = str(response.headers).lower()
            content_str = response.text.lower()
            
            for indicator in weblogic_indicators:
                if indicator.lower() in headers_str or indicator.lower() in content_str:
                    logger.info(f"[服务识别] {self.target}:{port} 疑似运行 Weblogic")
                    return True
            
            return False
            
        except Exception as e:
            logger.debug(f"Weblogic 检测失败 {self.target}:{port} - {e}")
            return False

