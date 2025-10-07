"""
Tool Dispatcher for VectorHunt AI
Executes tools based on structured JSON input from AI models.
"""
import asyncio
from typing import Dict, Any

from .tools.core_tools import NmapScanner, NucleiScanner, GobusterScanner
from .utils.logging import get_logger

logger = get_logger("dispatcher")

# A mapping from tool names that the AI can call to the actual tool-running classes.
# This is the key to making the system scalable. Adding a new tool means adding a new entry here.
TOOL_REGISTRY = {
    "nmap_scan": NmapScanner,
    "nuclei_scan": NucleiScanner,
    "gobuster_scan": GobusterScanner,
    # Add other tools here as they are created.
    # e.g., "http_security_analysis": HTTPAnalyzer,
}

async def execute_tool_from_json(tool_call: Dict[str, Any]) -> Dict[str, Any]:
    """
    Executes a tool based on a JSON object from an AI model.

    Args:
        tool_call: A dictionary, typically from a JSON object, with 'tool_name' and 'parameters'.
                   Example: {"tool_name": "nmap_scan", "parameters": {"target": "scanme.nmap.org"}}

    Returns:
        A dictionary containing the result of the tool execution.
    """
    tool_name = tool_call.get("tool_name")
    parameters = tool_call.get("parameters", {})

    if not tool_name:
        return {"success": False, "error": "Missing 'tool_name' in AI response."}

    if tool_name not in TOOL_REGISTRY:
        logger.error(f"Dispatcher received request for unknown tool: '{tool_name}'")
        return {"success": False, "error": f"Unknown tool: '{tool_name}'. Available tools: {list(TOOL_REGISTRY.keys())}"}

    logger.info(f"Dispatching tool '{tool_name}' with parameters: {parameters}")

    try:
        tool_class = TOOL_REGISTRY[tool_name]
        tool_instance = tool_class()

        # This is a simplified execution model. We assume the tool class has a primary
        # method like 'scan' or 'run' that accepts the parameters.
        # For a real system, you'd need a more robust way to map parameters to methods.
        # For now, we'll use a simple convention.

        # Example for NmapScanner
        if isinstance(tool_instance, NmapScanner):
            target = parameters.get("target")
            if not target:
                return {"success": False, "error": "Missing 'target' parameter for nmap_scan."}
            ports = parameters.get("ports", "")
            scan_type = parameters.get("scan_type", "-sV")
            result = await tool_instance.scan_target(target, ports, scan_type)
            logger.info(f"Successfully executed tool '{tool_name}'.")
            return result

        # Example for NucleiScanner
        elif isinstance(tool_instance, NucleiScanner):
            target = parameters.get("target")
            if not target:
                return {"success": False, "error": "Missing 'target' parameter for nuclei_scan."}
            severity = parameters.get("severity", "critical,high")
            tags = parameters.get("tags", "")
            result = await tool_instance.scan_target(target, severity, tags)
            logger.info(f"Successfully executed tool '{tool_name}'.")
            return result

        # Example for GobusterScanner
        elif isinstance(tool_instance, GobusterScanner):
            url = parameters.get("url")
            if not url:
                 return {"success": False, "error": "Missing 'url' parameter for gobuster_scan."}
            wordlist = parameters.get("wordlist", "/usr/share/wordlists/dirb/common.txt")
            result = await tool_instance.scan_directories(url, wordlist)
            logger.info(f"Successfully executed tool '{tool_name}'.")
            return result

        else:
            return {"success": False, "error": f"Tool '{tool_name}' is not implemented in the dispatcher yet."}

    except Exception as e:
        logger.error(f"Error executing tool '{tool_name}': {e}")
        return {"success": False, "error": str(e)}
