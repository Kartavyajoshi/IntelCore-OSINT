# scan_orchestrator.py - Orchestrates enhanced scanning with all modules
import os
import re
import sys
import json
import time
import datetime
import traceback
from pathlib import Path
from typing import Dict, Any, Optional

# Add functions directory to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'functions'))

from config import get_config
from logger import get_logger
from cache_manager import get_cache_manager
from database import get_database
from enhanced_executor import execute_parallel_modules, ModuleStatus
from api_utils import ValidationUtils, get_api_session
from dotenv import load_dotenv

load_dotenv()
logger = get_logger()

# Import all scanning modules
try:
    # Premium/API Modules
    from check_breach_leakcheck_public import check_breach_leakcheck_public
    from check_shodan_enhanced import get_shodan_profile
    from check_virustotal_advanced import check_virustotal_critical
    from detect_waf import detect_waf
    from dns_recon_advanced import dns_recon_passive
    from enumerate_directories_optimized import enumerate_directories_optimized
    from extract_forensic_details import extract_forensic_details
    from scan_ct_logs_compact import scan_ct_logs_compact
    from check_found_emails import check_found_emails
    from web_crawler import run_full_crawl
    from credential_intel import run_credential_intelligence
    from gov_data_aggregator import run_gov_data_scan
    from data_correlator import correlate_all_data
    
    # Free OSINT Modules (No API keys required)
    from google_dorking_osint import google_dorking_osint
    from wayback_machine_analyzer import wayback_machine_analyzer
    from dns_enum_advanced import dns_enum_advanced
    from technology_detection import technology_detection
    from certificate_analysis_free import certificate_analysis_free
    from http_headers_analysis import http_headers_analysis
    from network_scanner_free import network_scanner_free
    from ip_intelligence_free import ip_intelligence_free
    from social_media_enum import social_media_enum, search_breaches_for_username
    from public_leak_checker import public_leak_checker
    from whois_extended import whois_extended
    from wifi_device_enum import wifi_device_enum
except ImportError as e:
    logger.warning(f"[WARN] Optional Phase-1 import failed: {e}")

try:
    from generate_premium_report import generate_premium_report
except ImportError as e:
    logger.warning(f"[WARN] PDF report generator unavailable (missing dependency): {e}")
    generate_premium_report = None

try:
    from whois_lookup_deep import whois_lookup_deep
except ImportError as e:
    logger.warning(f"[WARN] whois_lookup_deep unavailable: {e}")
    whois_lookup_deep = None

# Advanced/Phase-2 modules – imported with graceful fallback
try:
    from subdomain_takeover_scanner import subdomain_takeover_scanner
except ImportError as e:
    logger.warning(f"[WARN] subdomain_takeover_scanner not available: {e}")
    subdomain_takeover_scanner = None

try:
    from dns_security_analyzer import dns_security_analyzer
except ImportError as e:
    logger.warning(f"[WARN] dns_security_analyzer not available: {e}")
    dns_security_analyzer = None

try:
    from threat_intel_lookup import threat_intel_lookup
except ImportError as e:
    logger.warning(f"[WARN] threat_intel_lookup not available: {e}")
    threat_intel_lookup = None

try:
    from metadata_extractor import metadata_extractor
except ImportError as e:
    logger.warning(f"[WARN] metadata_extractor not available: {e}")
    metadata_extractor = None

try:
    from email_osint_platform import email_osint_platform
except ImportError as e:
    logger.warning(f"[WARN] email_osint_platform not available: {e}")
    email_osint_platform = None

try:
    from phone_osint_platform import phone_osint_platform
except ImportError as e:
    logger.warning(f"[WARN] phone_osint_platform not available: {e}")
    phone_osint_platform = None

# v2 OSINT modules – imported with graceful fallback
try:
    from github_osint import github_osint_scan
except ImportError as e:
    logger.warning(f"[WARN] github_osint not available: {e}")
    github_osint_scan = None

try:
    from cloud_bucket_enum import cloud_bucket_enum
except ImportError as e:
    logger.warning(f"[WARN] cloud_bucket_enum not available: {e}")
    cloud_bucket_enum = None

try:
    from js_endpoint_scanner import js_endpoint_scanner
except ImportError as e:
    logger.warning(f"[WARN] js_endpoint_scanner not available: {e}")
    js_endpoint_scanner = None

try:
    from bgp_asn_intel import bgp_asn_intel
except ImportError as e:
    logger.warning(f"[WARN] bgp_asn_intel not available: {e}")
    bgp_asn_intel = None

try:
    from domain_intel import passive_domain_recon, crt_sh_subdomains
except ImportError as e:
    logger.warning(f"[WARN] domain_intel not available: {e}")
    passive_domain_recon = None
    crt_sh_subdomains = None

try:
    from knowledge_sources import gather_knowledge_sources
except ImportError as e:
    logger.warning(f"[WARN] knowledge_sources not available: {e}")
    gather_knowledge_sources = None

class ScanOrchestrator:
    """Orchestrates enhanced OSINT scans with robust error handling"""
    
    def __init__(self):
        self.config = get_config()
        self.cache = get_cache_manager()
        self.db = get_database()
        self.scan_results = {}
        self.scan_history = []
        self._cancelled = False
        self._progress_callback = None
        # Cached module results are replayed unless a caller explicitly asks for a
        # fresh collection (autonomous mode always wants live evidence).
        self._use_cache = True
        self._load_history_from_db()
    
    def _load_history_from_db(self):
        """Load recent scan history from database on startup"""
        try:
            recent = self.db.get_recent_scans(limit=50)
            for scan in reversed(recent):  # oldest first
                self.scan_history.append({
                    'target': scan.get('target', ''),
                    'timestamp': scan.get('timestamp', ''),
                    'scan_type': 'full',
                    'risk_score': scan.get('risk_score', 0),
                    'risk_level': scan.get('risk_level', 'LOW'),
                })
        except Exception as e:
            logger.warning(f"[HISTORY] Could not load scan history from DB: {e}")

    def cancel_scan(self):
        """Cancel a running scan"""
        self._cancelled = True
        logger.info("[CANCEL] Scan cancellation requested")

    def _check_cancelled(self):
        """Check if scan has been cancelled, raise if so"""
        if self._cancelled:
            raise InterruptedError("Scan cancelled by user")
    
    def run_free_osint_scan(
        self,
        domain: str,
        progress_callback=None,
        module_callback=None,
        selected_modules=None,
        use_cache: bool = True,
    ) -> Dict[str, Any]:
        """
        Execute quick scan using ONLY free OSINT modules (no API keys required)
        Perfect for initial reconnaissance or budget-constrained scans
        
        Args:
            domain: Target domain to scan
            progress_callback: Optional callback(module_name, status, current, total)
            use_cache: Replay cached module output instead of collecting fresh data
        """
        self._cancelled = False
        self._progress_callback = progress_callback
        self._use_cache = use_cache
        started_at = time.monotonic()
        
        logger.info(f"\n{'='*80}")
        logger.info(f"[FREE OSINT SCAN] Starting for: {domain}")
        logger.info(f"{'='*80}\n")
        
        results = {
            'target': domain,
            'timestamp': datetime.datetime.now().isoformat(),
            'scan_type': 'free_osint',
            'scan_status': 'running',
            'modules_completed': 0,
            'modules_total': 0
        }
        
        try:
            # Validate target
            valid, original, normalized = self.validate_target(domain)
            if not valid:
                logger.error(f"[VALIDATION] Invalid domain: {original}")
                results['error'] = f"Invalid domain: {normalized}"
                results['scan_status'] = 'failed'
                return results
            
            domain = normalized
            results['target'] = domain
            
            # Setup free modules only
            free_modules = {
                'google_dorking': lambda: self._cached_call('google_dorking', domain, 
                                                           google_dorking_osint, domain),
                'wayback': lambda: self._cached_call('wayback', domain, 
                                                    wayback_machine_analyzer, domain),
                'dns_enum': lambda: self._cached_call('dns_enum', domain, 
                                                     dns_enum_advanced, domain, True, True),
                'technology': lambda: self._cached_call('technology', domain, 
                                                       technology_detection, f'https://{domain}'),
                'certificate': lambda: self._cached_call('cert_analysis', domain, 
                                                        certificate_analysis_free, domain),
                'http_headers': lambda: self._cached_call('http_headers', domain, 
                                                         http_headers_analysis, domain),
                'ip_intelligence': lambda: self._cached_call('ip_intel', domain, 
                                                            ip_intelligence_free, domain),
                'whois_extended': lambda: self._cached_call('whois_ext', domain, 
                                                           whois_extended, domain),
            }
            if github_osint_scan and self.config.scan.enable_github_osint:
                free_modules['github_osint'] = lambda: self._cached_call(
                    'github_osint', domain, github_osint_scan, domain
                )
            if cloud_bucket_enum and self.config.scan.enable_cloud_buckets:
                free_modules['cloud_buckets'] = lambda: self._cached_call(
                    'cloud_buckets', domain, cloud_bucket_enum, domain
                )
            if js_endpoint_scanner and self.config.scan.enable_js_endpoints:
                free_modules['js_endpoints'] = lambda: self._cached_call(
                    'js_endpoints', domain, js_endpoint_scanner, domain
                )
            if bgp_asn_intel and self.config.scan.enable_bgp_asn:
                free_modules['bgp_asn'] = lambda: self._cached_call(
                    'bgp_asn', domain, bgp_asn_intel, domain
                )
            if dns_security_analyzer and self.config.scan.enable_dns_security:
                free_modules['dns_security'] = lambda: self._cached_call(
                    'dns_security', domain, dns_security_analyzer, domain
                )
            if subdomain_takeover_scanner and self.config.scan.enable_subdomain_takeover:
                # Seed the takeover scan with certificate-transparency subdomains.
                # crt.sh results are cached inside domain_intel, so this shares the
                # fetch the dns_enum module performs instead of duplicating it.
                free_modules['subdomain_takeover'] = lambda: self._cached_call(
                    'subdomain_takeover', domain, self._run_takeover_with_ct, domain
                )
            if threat_intel_lookup and self.config.scan.enable_threat_intel:
                free_modules['threat_intel'] = lambda: self._cached_call(
                    'threat_intel', domain, threat_intel_lookup, domain
                )
            if passive_domain_recon:
                free_modules['domain_intel'] = lambda: self._cached_call(
                    'domain_intel', domain, passive_domain_recon, domain
                )
            if gather_knowledge_sources and getattr(self.config.scan, 'enable_knowledge_sources', True):
                free_modules['knowledge_sources'] = lambda: self._cached_call(
                    'knowledge_sources', domain, gather_knowledge_sources, domain
                )
            if selected_modules:
                allowed = set(selected_modules)
                if 'port_scan' in allowed:
                    free_modules['port_scan'] = lambda: network_scanner_free(
                        domain,
                        port_range="21,22,25,53,80,110,143,443,445,993,995,1433,3306,3389,5432,6379,8080,8443",
                        timeout=2,
                    )
                if 'waf_detection' in allowed:
                    free_modules['waf_detection'] = lambda: {'status': 'completed', 'target': domain, 'waf_results': detect_waf(domain, [])}
                if 'metadata' in allowed and metadata_extractor:
                    free_modules['metadata'] = lambda: self._cached_call('metadata', domain, metadata_extractor, domain)
                if 'leak_check' in allowed:
                    free_modules['leak_check'] = lambda: self._cached_call('leak_check', domain, public_leak_checker, domain)
                filtered = {k: v for k, v in free_modules.items() if k in allowed}
                if filtered:
                    free_modules = filtered
            
            results['modules_total'] = len(free_modules)
            
            logger.info(f"[FREE SCAN] Running {len(free_modules)} free OSINT modules\n")
            
            # Execute modules
            module_results, status_report = execute_parallel_modules(
                free_modules,
                max_workers=self.config.scan.max_threads,
                timeout_per_module=self.config.scan.timeout_per_module,
                retry_count=1,
                module_callback=module_callback,
                cancel_check=lambda: self._cancelled,
            )
            
            self.scan_results = module_results
            results.update(module_results)
            results['modules_completed'] = status_report['status_summary'].get('completed', 0)
            results['execution_report'] = status_report
            
            # Notify progress and check for cancellation
            if self._progress_callback:
                self._progress_callback('free_osint_modules', 'completed',
                                        results['modules_completed'], results['modules_total'])
            self._check_cancelled()
            
            # Calculate risk score
            logger.info("[ANALYSIS] Calculating risk score from free modules...")
            risk_data = self.calculate_risk_score(results)
            results['risk_score'] = risk_data
            results['findings'] = risk_data.get('findings', [])
            
            # Add to history & persist
            self.scan_history.append({
                'target': domain,
                'timestamp': results['timestamp'],
                'scan_type': 'free_osint',
                'risk_score': risk_data['score'],
                'risk_level': risk_data['level']
            })
            results['duration'] = round(time.monotonic() - started_at, 2)
            results['scan_status'] = 'completed'
            self.db.save_scan(results)
            
            logger.info(f"\n{'='*80}")
            logger.info(f"[FREE OSINT COMPLETE] Finished successfully!")
            logger.info(f"Risk Score: {risk_data['score']}/100 ({risk_data['level']})")
            logger.info(f"{'='*80}\n")
        
        except InterruptedError:
            logger.info("[FREE SCAN] Scan cancelled by user")
            results['scan_status'] = 'cancelled'
        except Exception as e:
            logger.error(f"[FREE SCAN ERROR] {e}")
            traceback.print_exc()
            results['scan_status'] = 'failed'
            results['error'] = str(e)
        
        return results
    
    def validate_target(self, target: str) -> tuple[bool, str, str]:
        """Validate and normalize target"""
        target = target.strip()
        target = target.replace('http://', '').replace('https://', '').split('/')[0].lower()
        valid, normalized = ValidationUtils.validate_domain(target)
        if not valid:
            return False, target, normalized
        return True, target, normalized
    
    def _setup_modules(self, domain: str, api_keys: Dict[str, str]) -> Dict[str, callable]:
        """Setup scanning modules with API keys"""
        modules = {}
        config = self.config.scan
        
        # ===== FREE OSINT MODULES (No API Required) =====
        
        # Google Dorking
        if config.enable_google_dorking:
            modules['google_dorking'] = lambda: self._cached_call('google_dorking', domain, 
                                                                 google_dorking_osint, domain)
        
        # Wayback Machine Analysis
        if config.enable_wayback_machine:
            modules['wayback_analysis'] = lambda: self._cached_call('wayback', domain, 
                                                                    wayback_machine_analyzer, domain)
        
        # Advanced DNS Enumeration
        if config.enable_dns_brute:
            modules['dns_enum'] = lambda: self._cached_call('dns_enum', domain, 
                                                           dns_enum_advanced, domain, True, True)
        
        # Technology Detection
        if config.enable_tech_detection:
            modules['technology'] = lambda: self._cached_call('technology', domain, 
                                                             technology_detection, f'https://{domain}')
        
        # Certificate Analysis
        if config.enable_cert_analysis:
            modules['certificates_free'] = lambda: self._cached_call('cert_analysis', domain, 
                                                                     certificate_analysis_free, domain)
        
        # HTTP Headers & Metadata Analysis
        if config.enable_http_analysis:
            modules['http_headers'] = lambda: self._cached_call('http_headers', domain, 
                                                               http_headers_analysis, domain)
        
        # IP Intelligence
        if config.enable_ip_intel:
            modules['ip_intelligence'] = lambda: self._cached_call('ip_intel', domain, 
                                                                  ip_intelligence_free, domain)
        
        # Extended WHOIS
        if config.enable_whois_extended:
            modules['whois_extended'] = lambda: self._cached_call('whois_ext', domain, 
                                                                 whois_extended, domain)
        
        # Social Media Enumeration
        if config.enable_social_enum:
            modules['social_media'] = lambda: self._cached_call('social_media', domain, 
                                                               social_media_enum, domain)
        
        # Public Leak Checker
        if config.enable_leak_checker:
            modules['leak_check'] = lambda: self._cached_call('leak_check', domain, 
                                                             public_leak_checker, domain)
        
        # WiFi Device Enumeration
        if config.enable_wifi_enum:
            modules['wifi_devices'] = lambda: self._cached_call('wifi_enum', domain,
                                                               wifi_device_enum, domain)

        # Network Port Scanner (previously missing from full scan)
        if config.enable_port_scan:
            modules['port_scan'] = lambda: self._run_port_scan(domain)

        # ===== ADVANCED OSINT MODULES (Phase 2) =====

        # Subdomain Takeover Scanner
        if config.enable_subdomain_takeover and subdomain_takeover_scanner:
            # Collect subdomains discovered so far for deeper analysis
            _d = domain  # capture for lambda
            modules['subdomain_takeover'] = lambda: self._cached_call(
                'subdomain_takeover', _d, subdomain_takeover_scanner, _d
            )

        # DNS Security Analysis (SPF/DMARC/MTA-STS/DNSSEC)
        if config.enable_dns_security and dns_security_analyzer:
            _d = domain
            modules['dns_security'] = lambda: self._cached_call(
                'dns_security', _d, dns_security_analyzer, _d
            )

        # Threat Intelligence Lookup
        if config.enable_threat_intel and threat_intel_lookup:
            _d = domain
            modules['threat_intel'] = lambda: self._cached_call(
                'threat_intel', _d, threat_intel_lookup, _d
            )

        # Passive domain intelligence (RDAP registry + certificate transparency)
        if passive_domain_recon:
            _d = domain
            modules['domain_intel'] = lambda: self._cached_call(
                'domain_intel', _d, passive_domain_recon, _d
            )

        # Zero-key public knowledge sources (InternetDB, RIPEstat, GreyNoise, DShield, PeeringDB)
        if gather_knowledge_sources and getattr(config, 'enable_knowledge_sources', True):
            _d = domain
            modules['knowledge_sources'] = lambda: self._cached_call(
                'knowledge_sources', _d, gather_knowledge_sources, _d
            )

        # Metadata Extraction from public files
        if config.enable_metadata_extractor and metadata_extractor:
            _d = domain
            modules['metadata'] = lambda: self._cached_call(
                'metadata', _d, metadata_extractor, _d
            )

        # ===== PREMIUM/API MODULES =====
        
        # Certificate Transparency Logs
        if config.enable_waf_detection:
            modules['certificates'] = lambda: self._cached_call('certificates', domain, 
                                                                scan_ct_logs_compact, domain)
        
        # DNS Reconnaissance
        modules['dns'] = lambda: self._cached_call('dns', domain, dns_recon_passive, domain)
        
        # WHOIS Lookup (fallback to whois_extended if python-whois unavailable)
        if whois_lookup_deep:
            modules['whois'] = lambda: self._cached_call('whois', domain, whois_lookup_deep, domain)
        else:
            modules['whois'] = lambda: self._cached_call('whois_ext', domain, whois_extended, domain)
        
        # Shodan
        if api_keys.get('shodan'):
            modules['shodan'] = lambda: self._cached_call('shodan', domain, 
                                                          get_shodan_profile, domain, 
                                                          api_keys.get('shodan'))
        
        # VirusTotal
        if api_keys.get('virustotal'):
            modules['virustotal'] = lambda: self._cached_call('virustotal', domain, 
                                                              check_virustotal_critical, domain, 
                                                              api_keys.get('virustotal'))
        
        # WAF Detection
        if config.enable_waf_detection:
            modules['waf'] = lambda: self._run_waf_detection(domain)
        
        # Directory Enumeration
        if config.enable_directory_enum:
            modules['directories'] = lambda: self._run_directory_enum(domain)
        
        # Forensic Extraction
        if config.enable_forensics:
            modules['forensics'] = lambda: self._cached_call('forensics', domain, 
                                                             extract_forensic_details, domain, [])
        
        # Email Validation
        if config.enable_email_validation:
            modules['email_enumeration'] = lambda: self._run_email_validation(domain)
        
        # Breach Checking
        if config.enable_breach_check:
            modules['breaches'] = lambda: self._run_breach_check(domain)
        
        return modules
    
    def _setup_phase2_modules(self, domain: str, api_keys: Dict[str, str]) -> Dict[str, callable]:
        """Setup phase 2 modules that depend on phase 1 results."""
        modules = {}
        
        # Web Crawler
        if self.config.scan.enable_crawler:
            modules['crawler'] = lambda: run_full_crawl(
                domain,
                max_depth=self.config.crawler.max_depth,
                max_pages=self.config.crawler.max_pages,
                enable_deep=self.config.crawler.enable_deep_web,
                enable_dark=self.config.crawler.enable_dark_web,
                tor_port=self.config.crawler.tor_port,
            )
        
        # Credential Intelligence
        if self.config.scan.enable_credential_intel:
            emails = self._collect_emails()
            modules['credential_intel'] = lambda: run_credential_intelligence(
                domain, emails, api_keys
            )
        
        # Government Data
        if self.config.scan.enable_gov_data:
            ip_list = self._collect_ips()
            modules['gov_data'] = lambda: run_gov_data_scan(
                domain, ip_list, company_name=None
            )

        # v2 OSINT Modules
        if github_osint_scan and self.config.scan.enable_github_osint:
            modules['github_osint'] = lambda: self._cached_call(
                'github_osint', domain, github_osint_scan, domain
            )
        if cloud_bucket_enum and self.config.scan.enable_cloud_buckets:
            modules['cloud_buckets'] = lambda: self._cached_call(
                'cloud_buckets', domain, cloud_bucket_enum, domain
            )
        if js_endpoint_scanner and self.config.scan.enable_js_endpoints:
            modules['js_endpoints'] = lambda: self._cached_call(
                'js_endpoints', domain, js_endpoint_scanner, domain
            )
        if bgp_asn_intel and self.config.scan.enable_bgp_asn:
            modules['bgp_asn'] = lambda: self._cached_call(
                'bgp_asn', domain, bgp_asn_intel, domain
            )
        
        return modules

    def _run_takeover_with_ct(self, domain: str) -> Dict[str, Any]:
        """Run the takeover scan with passively discovered subdomains as seeds."""
        seeds: list = []
        if crt_sh_subdomains:
            try:
                seeds = crt_sh_subdomains(domain).get("subdomains", [])
            except Exception as exc:
                logger.warning(f"[TAKEOVER] Could not seed from CT logs: {exc}")
        out = subdomain_takeover_scanner(domain, seeds)
        if isinstance(out, dict):
            out.setdefault("seeded_subdomains", len(seeds))
        return out

    def _cached_call(self, module_name: str, target: str, func, *args, **kwargs):
        """Call function with caching (bypassed when the run requests live data)."""
        if not self._use_cache:
            return func(*args, **kwargs)
        cached = self.cache.get(module_name, target)
        if cached is not None:
            return cached
        result = func(*args, **kwargs)
        self.cache.set(module_name, target, result)
        return result
    
    def _collect_emails(self):
        """Collect all emails from phase 1 results."""
        emails = []
        forensics = self.scan_results.get('forensics', {})
        if isinstance(forensics, dict):
            for res in forensics.get('results', []):
                emails.extend(res.get('emails', []))
        email_enum = self.scan_results.get('email_enumeration', {})
        if isinstance(email_enum, dict):
            for vr in email_enum.get('data', {}).get('validation_results', []):
                emails.append(vr.get('email', ''))
        return list(set(filter(None, emails)))

    def _collect_ips(self):
        """Collect all IPs from phase 1 results."""
        ips = []
        dns_data = self.scan_results.get('dns', {})
        if isinstance(dns_data, dict):
            ips.extend(dns_data.get('infrastructure', {}).get('ip_addresses', []))
        return list(set(ips))

    def _run_waf_detection(self, domain: str):
        """Run WAF detection with subdomains"""
        try:
            ct_data = self.scan_results.get('certificates', {})
            subdomains = []
            if isinstance(ct_data, dict):
                for cert in ct_data.get('certificates', []):
                    subdomains.extend(cert.get('subdomains', []))
            subdomains = list(set(subdomains))[:self.config.scan.max_subdomains]
            return detect_waf(domain, subdomains)
        except Exception as e:
            logger.error(f"[WAF DETECTION ERROR] {e}")
            return {'status': 'error', 'results': []}
    
    def _run_directory_enum(self, domain: str):
        """Run directory enumeration with timeout"""
        try:
            ct_data = self.scan_results.get('certificates', {})
            subdomains = []
            if isinstance(ct_data, dict):
                for cert in ct_data.get('certificates', []):
                    subdomains.extend(cert.get('subdomains', []))
            subdomains = list(set(subdomains))[:self.config.scan.max_subdomains]
            return enumerate_directories_optimized(
                domain, subdomains, max_threads=self.config.scan.max_threads
            )
        except Exception as e:
            logger.error(f"[DIRECTORY ENUM ERROR] {e}")
            return {'status': 'error', 'results': []}
    
    def _run_email_validation(self, domain: str):
        """Run email validation with found emails"""
        try:
            forensics = self.scan_results.get('forensics', {})
            emails = []
            if isinstance(forensics, dict):
                for res in forensics.get('results', []):
                    emails.extend(res.get('emails', []))
            emails = list(set(emails))
            return check_found_emails(domain, emails)
        except Exception as e:
            logger.error(f"[EMAIL VALIDATION ERROR] {e}")
            return {'data': {}}
    
    def _run_breach_check(self, domain: str):
        """Run breach check with collected emails"""
        try:
            emails = self._collect_emails()
            return check_breach_leakcheck_public(emails)
        except Exception as e:
            logger.error(f"[BREACH CHECK ERROR] {e}")
            return {'status': 'error', 'results': []}
    
    def _run_port_scan(self, domain: str):
        """Run port scanning on target"""
        try:
            # Common port range for initial scan
            port_range = self.config.scan.port_range if hasattr(self.config.scan, 'port_range') else "1-1000"
            timeout = self.config.scan.port_timeout if hasattr(self.config.scan, 'port_timeout') else 5
            
            return network_scanner_free(domain, port_range=port_range, timeout=timeout)
        except Exception as e:
            logger.error(f"[PORT SCAN ERROR] {e}")
            return {'status': 'error', 'message': str(e)}
    
    def calculate_risk_score(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Calculate composite risk score from all modules."""
        from calculate_risk import calculate_risk_score as compute_risk
        result = compute_risk(data)
        if 'Unable to calculate' in str(result.get('factors', [])):
            logger.error(f"[RISK CALCULATION ERROR] {result['factors'][0]}")
        return result
    
    def run_full_scan(self, domain: str, api_keys: Dict[str, str] = None, progress_callback=None, module_callback=None) -> Dict[str, Any]:
        """Execute complete OSINT scan with all modules
        
        Args:
            domain: Target domain to scan
            api_keys: Optional dict of API keys
            progress_callback: Optional callback(module_name, status, current, total)
        """
        self._cancelled = False
        self._progress_callback = progress_callback
        started_at = time.monotonic()
        
        logger.info(f"\n{'='*80}")
        logger.info(f"[START] ENHANCED OSINT SCAN FOR: {domain}")
        logger.info(f"{'='*80}\n")
        
        api_keys = api_keys or {}
        
        results = {
            'target': domain,
            'timestamp': datetime.datetime.now().isoformat(),
            'scan_status': 'running',
            'modules_completed': 0,
            'modules_total': 0
        }
        
        try:
            # Validate target
            valid, original, normalized = self.validate_target(domain)
            if not valid:
                logger.error(f"[VALIDATION] Invalid domain: {original}")
                results['error'] = f"Invalid domain: {normalized}"
                results['scan_status'] = 'failed'
                return results
            
            domain = normalized
            results['target'] = domain
            
            # ---- PHASE 1: Core modules ----
            modules = self._setup_modules(domain, api_keys)
            results['modules_total'] = len(modules)
            
            logger.info(f"[PHASE 1] Running {len(modules)} core modules\n")
            
            module_results, status_report = execute_parallel_modules(
                modules,
                max_workers=self.config.scan.max_threads,
                timeout_per_module=self.config.scan.timeout_per_module,
                retry_count=self.config.api.retry_attempts,
                module_callback=module_callback,
                cancel_check=lambda: self._cancelled,
            )
            
            self.scan_results = module_results
            results.update(module_results)
            
            # Notify progress and check for cancellation after phase 1
            if self._progress_callback:
                completed = status_report['status_summary'].get('completed', 0)
                self._progress_callback('phase1', 'completed', completed, results['modules_total'])
            self._check_cancelled()
            
            # ---- PHASE 2: Advanced modules (depend on phase 1) ----
            phase2_modules = self._setup_phase2_modules(domain, api_keys)
            if phase2_modules:
                results['modules_total'] += len(phase2_modules)
                logger.info(f"\n[PHASE 2] Running {len(phase2_modules)} advanced modules\n")
                
                p2_results, p2_status = execute_parallel_modules(
                    phase2_modules,
                    max_workers=min(self.config.scan.max_threads, 4),
                    timeout_per_module=self.config.scan.timeout_per_module * 2,
                    retry_count=1,
                    module_callback=module_callback,
                    cancel_check=lambda: self._cancelled,
                )
                
                self.scan_results.update(p2_results)
                results.update(p2_results)
                
                # Merge status reports
                status_report['status_summary']['completed'] = (
                    status_report['status_summary'].get('completed', 0) +
                    p2_status['status_summary'].get('completed', 0)
                )
            
            results['modules_completed'] = status_report['status_summary'].get('completed', 0)
            results['execution_report'] = status_report
            
            # Notify progress and check for cancellation after phase 2
            if self._progress_callback:
                self._progress_callback('phase2', 'completed',
                                        results['modules_completed'], results['modules_total'])
            self._check_cancelled()
            
            # ---- PHASE 3: Correlation ----
            if self.config.scan.enable_correlation:
                logger.info("\n[PHASE 3] Running data correlation...\n")
                try:
                    results['correlations'] = correlate_all_data(results)
                except Exception as e:
                    logger.error(f"[CORRELATION ERROR] {e}")
                    results['correlations'] = {}
            
            # Calculate risk score
            logger.info("[ANALYSIS] Calculating risk score...")
            risk_data = self.calculate_risk_score(results)
            results['risk_score'] = risk_data
            results['findings'] = risk_data.get('findings', [])
            
            # Generate PDF report (optional if matplotlib/reportlab installed)
            if generate_premium_report:
                logger.info("[REPORT] Generating PDF report...")
                try:
                    pdf_path = generate_premium_report(results)
                    if pdf_path and os.path.exists(pdf_path):
                        results['report_file'] = pdf_path
                        logger.info(f"[OK] PDF Generated: {pdf_path}")
                    else:
                        results['report_file'] = None
                except Exception as e:
                    logger.error(f"[PDF ERROR] {e}")
                    results['report_file'] = None
            else:
                results['report_file'] = None
            
            # Save JSON dump
            try:
                timestamp_str = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
                dump_dir = self.config.report.report_dir
                os.makedirs(dump_dir, exist_ok=True)
                safe_domain = re.sub(r"[^A-Za-z0-9._-]+", "_", str(domain or "scan")).strip("._") or "scan"
                dump_filename = os.path.join(dump_dir, f"{safe_domain}_{timestamp_str}_dump.json")
                
                with open(dump_filename, 'w') as f:
                    json.dump(results, f, indent=4, default=str)
                
                results['dump_file'] = dump_filename
                logger.info(f"[OK] JSON dump saved: {dump_filename}")

                # Save HTML report
                html_filename = os.path.join(dump_dir, f"{safe_domain}_{timestamp_str}_report.html")
                try:
                    from functions.html_report_generator import generate_html_report
                    html_content = generate_html_report(results)
                    with open(html_filename, 'w', encoding='utf-8') as f:
                        f.write(html_content)
                    logger.info(f"[OK] HTML report saved: {html_filename}")
                except Exception as html_err:
                    logger.error(f"[HTML REPORT ERROR] {html_err}")
            except Exception as e:
                logger.error(f"[DUMP ERROR] {e}")
            
            results['duration'] = round(time.monotonic() - started_at, 2)
            # Save to database
            self.db.save_scan(results)
            
            # Add to history
            self.scan_history.append({
                'target': domain,
                'timestamp': results['timestamp'],
                'risk_score': risk_data['score'],
                'risk_level': risk_data['level']
            })
            
            results['scan_status'] = 'completed'
            
            logger.info(f"\n{'='*80}")
            logger.info(f"[COMPLETE] Scan finished successfully!")
            logger.info(f"Risk Score: {risk_data['score']}/100 ({risk_data['level']})")
            logger.info(f"{'='*80}\n")
        
        except InterruptedError:
            logger.info("[SCAN] Scan cancelled by user")
            results['scan_status'] = 'cancelled'
        except Exception as e:
            logger.error(f"[SCAN FATAL ERROR] {e}")
            traceback.print_exc()
            results['scan_status'] = 'failed'
            results['error'] = str(e)
        
        self.scan_results[domain] = results
        return results
    
    def get_scan_history(self, limit: int = 50):
        """Get recent scan history"""
        return self.scan_history[-limit:]
    
    def get_cache_stats(self):
        """Get cache statistics"""
        return self.cache.get_stats()
    
    def get_database_stats(self):
        """Get database statistics"""
        return self.db.get_statistics()

# Global orchestrator instance
_orchestrator = None

def get_orchestrator() -> ScanOrchestrator:
    """Get global orchestrator instance"""
    global _orchestrator
    if _orchestrator is None:
        _orchestrator = ScanOrchestrator()
    return _orchestrator
