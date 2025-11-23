"""
CDN 检测模块
通过多地 nslookup 解析判断目标是否部署了 CDN
"""
import socket
import dns.resolver
import ipaddress
from typing import List, Set, Optional, Tuple
from utils.logger import setup_logger

logger = setup_logger(__name__)


class CDNChecker:
    """CDN 检测器"""
    
    # 知名 CDN 服务商 IP 段（部分示例）
    CDN_IP_RANGES = [
        # Cloudflare
        "173.245.48.0/20",
        "103.21.244.0/22",
        "103.22.200.0/22",
        # Akamai
        "23.0.0.0/12",
        "104.64.0.0/10",
        # Fastly
        "151.101.0.0/16",
        # Amazon CloudFront
        "13.32.0.0/15",
        "13.35.0.0/16",
        # 阿里云 CDN
        "47.246.0.0/16",
        # 腾讯云 CDN
        "119.28.0.0/16",
    ]
    
    def __init__(self, ip_threshold: int = 10):
        """
        初始化 CDN 检测器
        
        Args:
            ip_threshold: IP 数量阈值，超过此值判定为 CDN
        """
        self.ip_threshold = ip_threshold
        self.cdn_ranges = [ipaddress.ip_network(range_str) for range_str in self.CDN_IP_RANGES]
    
    def check_cdn(self, domain: str) -> Tuple[bool, Optional[List[str]]]:
        """
        检测目标域名是否部署了 CDN
        
        Args:
            domain: 目标域名
        
        Returns:
            tuple: (是否CDN, IP地址列表)
        """
        try:
            # 获取 A 记录
            ips = self._get_dns_records(domain)
            
            if not ips:
                logger.warning(f"无法解析域名: {domain}")
                return False, None
            
            # 检查 IP 数量
            if len(ips) >= self.ip_threshold:
                logger.info(f"[CDN检测] {domain} 返回 {len(ips)} 个IP，判定为CDN")
                return True, ips
            
            # 检查是否属于 CDN IP 段
            for ip in ips:
                if self._is_cdn_ip(ip):
                    logger.info(f"[CDN检测] {domain} 的IP {ip} 属于CDN网段")
                    return True, ips
            
            logger.info(f"[CDN检测] {domain} 未检测到CDN，真实IP: {ips[0] if ips else 'N/A'}")
            return False, ips
            
        except Exception as e:
            logger.error(f"CDN检测失败 {domain}: {e}")
            return False, None
    
    def _get_dns_records(self, domain: str) -> List[str]:
        """
        获取域名的 DNS A 记录
        
        Args:
            domain: 域名
        
        Returns:
            List[str]: IP 地址列表
        """
        ips = set()
        
        try:
            # 使用 dns.resolver 查询 A 记录
            answers = dns.resolver.resolve(domain, 'A')
            for answer in answers:
                ips.add(str(answer))
        except Exception as e:
            logger.debug(f"DNS查询失败 {domain}: {e}")
        
        # 备用方案：使用 socket.gethostbyname
        try:
            ip = socket.gethostbyname(domain)
            ips.add(ip)
        except Exception as e:
            logger.debug(f"Socket解析失败 {domain}: {e}")
        
        return list(ips)
    
    def _is_cdn_ip(self, ip_str: str) -> bool:
        """
        检查 IP 是否属于 CDN 网段
        
        Args:
            ip_str: IP 地址字符串
        
        Returns:
            bool: 是否属于 CDN
        """
        try:
            ip = ipaddress.ip_address(ip_str)
            for cdn_range in self.cdn_ranges:
                if ip in cdn_range:
                    return True
        except ValueError:
            pass
        
        return False
    
    def get_real_ip(self, domain: str) -> Optional[str]:
        """
        获取真实 IP（如果检测到 CDN，返回 None）
        
        Args:
            domain: 域名
        
        Returns:
            Optional[str]: 真实 IP 地址，如果检测到 CDN 则返回 None
        """
        is_cdn, ips = self.check_cdn(domain)
        
        if is_cdn:
            return None
        
        return ips[0] if ips else None

