"""
OSINT (Open-Source Intelligence) tools for VectorHunt AI.
Provides interfaces for tools that gather information from public sources.
"""

import asyncio
import json
import tempfile
from typing import Dict, List, Any

from ..utils.logging import get_logger
from ..utils.validators import InputValidator


class TheHarvesterScanner:
    """theHarvester tool interface for gathering emails, subdomains, hosts, etc."""

    def __init__(self):
        self.logger = get_logger("theharvester_scanner")

    async def scan(self, domain: str, sources: str = "all", timeout: int = 600) -> Dict[str, Any]:
        """
        Run theHarvester against a domain.
        :param domain: The domain to scan.
        :param sources: Comma-separated list of data sources (e.g., 'google,bing,linkedin').
        :param timeout: The timeout for the scan in seconds.
        """
        if not InputValidator.validate_domain(domain):
            raise ValueError(f"Invalid domain: {domain}")

        results = {
            "domain": domain,
            "sources": sources,
            "emails": [],
            "hosts": [],
            "ips": [],
            "success": False
        }

        output_filename_base = ""
        try:
            # Get a unique temporary filename base.
            # We use a context manager to create and immediately delete the file,
            # which safely gives us a unique path to use as a base name.
            with tempfile.NamedTemporaryFile(mode='w', delete=True, suffix='') as tmp_file:
                output_filename_base = tmp_file.name

            output_filename_json = f"{output_filename_base}.json"

            cmd = [
                "theHarvester",
                "-d", domain,
                "-b", sources,
                "-f", output_filename_base  # theHarvester uses this as a base name for its output files
            ]

            self.logger.info(f"Executing theHarvester scan: {' '.join(cmd)}")

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )

            if process.returncode != 0:
                error_msg = stderr.decode()
                self.logger.error(f"theHarvester scan for {domain} failed. Error: {error_msg}")
                results["error"] = error_msg
                return results

            # Read the JSON output file created by theHarvester
            with open(output_filename_json, 'r') as f:
                harvester_data = json.load(f)

            results.update({
                "emails": harvester_data.get("emails", []),
                "hosts": harvester_data.get("hosts", []),
                "ips": harvester_data.get("ips", []),
                "success": True,
            })

            self.logger.info(f"theHarvester found {len(results['emails'])} emails and {len(results['hosts'])} hosts for {domain}.")

        except FileNotFoundError:
            msg = "TheHarvester is not installed or not in PATH."
            self.logger.error(msg)
            results["error"] = msg
        except json.JSONDecodeError:
            msg = f"Failed to parse theHarvester output file: {output_filename_json}"
            self.logger.error(msg)
            results["error"] = msg
        except Exception as e:
            self.logger.error(f"An unexpected error occurred during theHarvester scan: {e}")
            results["error"] = str(e)
        finally:
            # Clean up the temporary files created by theHarvester
            import os
            if output_filename_base:
                output_filename_json = f"{output_filename_base}.json"
                output_filename_xml = f"{output_filename_base}.xml"
                if os.path.exists(output_filename_json):
                    os.remove(output_filename_json)
                if os.path.exists(output_filename_xml):
                    os.remove(output_filename_xml)

        return results
