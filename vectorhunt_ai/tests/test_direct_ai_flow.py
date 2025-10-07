import pytest
import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

# Patch the entire Config class to prevent any validation at import time.
with patch('vectorhunt_ai.config.Config', MagicMock()):
    from vectorhunt_ai.dispatcher import execute_tool_from_json
    from vectorhunt_ai.tools.core_tools import NmapScanner

# Mark all tests in this file as async
pytestmark = pytest.mark.asyncio

@pytest.fixture
def mock_nmap_scanner():
    """Fixture to mock the NmapScanner."""
    # We patch the class within the tools module where it's defined
    with patch('vectorhunt_ai.tools.core_tools.NmapScanner') as mock_class:
        # Create an instance of the mock class
        mock_instance = mock_class.return_value
        # Make its scan_target method an AsyncMock so we can `await` it
        mock_instance.scan_target = AsyncMock(return_value={
            "success": True,
            "stdout": "Nmap scan report for scanme.nmap.org...",
            "open_ports": [22, 80]
        })
        yield mock_instance

async def test_dispatcher_success_nmap(mock_nmap_scanner):
    """
    Tests that the dispatcher can successfully call the NmapScanner
    with a valid tool call object.
    """
    # This is the kind of object we expect from the AI model
    tool_call = {
        "tool_name": "nmap_scan",
        "parameters": {
            "target": "scanme.nmap.org",
            "scan_type": "-sV -p 22,80",
            "ports": "22,80"
        }
    }

    # Since the NmapScanner is mocked, this won't perform a real scan
    result = await execute_tool_from_json(tool_call)

    # 1. Check that the result from the dispatcher is what the mock returned
    assert result["success"] is True
    assert result["stdout"] == "Nmap scan report for scanme.nmap.org..."

    # 2. Check that the mocked scanner's `scan_target` method was called
    mock_nmap_scanner.scan_target.assert_awaited_once()

    # 3. Check that it was called with the correct arguments from the tool_call
    mock_nmap_scanner.scan_target.assert_awaited_with(
        "scanme.nmap.org",
        "22,80",
        "-sV -p 22,80"
    )

async def test_dispatcher_unknown_tool():
    """
    Tests that the dispatcher returns a specific error when the tool_name
    is not in its registry.
    """
    tool_call = {
        "tool_name": "non_existent_tool",
        "parameters": {"target": "example.com"}
    }

    result = await execute_tool_from_json(tool_call)

    assert result["success"] is False
    assert "Unknown tool" in result["error"]
    assert "non_existent_tool" in result["error"]

async def test_dispatcher_missing_tool_name():
    """
    Tests that the dispatcher returns an error if the 'tool_name' key is missing.
    """
    tool_call = {
        "parameters": {"target": "example.com"}
    }

    result = await execute_tool_from_json(tool_call)

    assert result["success"] is False
    assert "Missing 'tool_name'" in result["error"]

async def test_dispatcher_missing_required_parameter():
    """
    Tests that the dispatcher returns an error if a required parameter for a tool is missing.
    """
    tool_call = {
        "tool_name": "nmap_scan",
        "parameters": {"ports": "80"} # 'target' is missing
    }

    result = await execute_tool_from_json(tool_call)

    assert result["success"] is False
    assert "Missing 'target' parameter" in result["error"]
