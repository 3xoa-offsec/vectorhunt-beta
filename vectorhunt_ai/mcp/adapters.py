"""
MCP Adapters for multiple AI providers and platforms.
Enables VectorHunt AI to work with Claude, ChatGPT, Copilot, Gemini, and local models.
"""

import asyncio
import json
import aiohttp
import websockets
from typing import Dict, List, Any, Optional, AsyncGenerator
from abc import ABC, abstractmethod
from datetime import datetime

from vectorhunt_ai.utils.logging import get_logger
from vectorhunt_ai.config import config

logger = get_logger("mcp_adapters")


class BaseMCPAdapter(ABC):
    """Base class for MCP adapters"""
    
    def __init__(self, provider_name: str):
        self.provider_name = provider_name
        self.logger = get_logger(f"mcp_adapter_{provider_name}")
        self.streaming_enabled = True
        self.capabilities = []
    
    @abstractmethod
    async def initialize(self) -> bool:
        """Initialize the adapter"""
        pass
    
    @abstractmethod
    async def send_message(self, message: str, context: Dict[str, Any] = None) -> Dict[str, Any]:
        """Send message to AI provider"""
        pass
    
    @abstractmethod
    async def stream_message(self, message: str, context: Dict[str, Any] = None) -> AsyncGenerator[str, None]:
        """Stream message for real-time updates"""
        pass
    
    @abstractmethod
    async def get_capabilities(self) -> List[str]:
        """Get provider capabilities"""
        pass


class ClaudeAdapter(BaseMCPAdapter):
    """Native Claude MCP adapter with streaming support"""
    
    def __init__(self):
        super().__init__("claude")
        self.api_key = config.ai.anthropic_api_key
        self.base_url = "https://api.anthropic.com/v1"
        self.session = None
        self.model = "claude-3-sonnet-20240229"
    
    async def initialize(self) -> bool:
        """Initialize Claude adapter"""
        try:
            if not self.api_key:
                self.logger.error("Anthropic API key not configured")
                return False
            
            self.session = aiohttp.ClientSession()
            
            # Test connection
            headers = {
                "x-api-key": self.api_key,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json"
            }
            
            async with self.session.get(f"{self.base_url}/models", headers=headers) as response:
                if response.status == 200:
                    self.logger.info("Claude adapter initialized successfully")
                    return True
                else:
                    self.logger.error(f"Claude API connection failed: {response.status}")
                    return False
                    
        except Exception as e:
            self.logger.error(f"Failed to initialize Claude adapter: {e}")
            return False
    
    async def send_message(self, message: str, context: Dict[str, Any] = None) -> Dict[str, Any]:
        """Send message to Claude"""
        try:
            headers = {
                "x-api-key": self.api_key,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json"
            }
            
            payload = {
                "model": self.model,
                "max_tokens": 4096,
                "messages": [{"role": "user", "content": message}]
            }
            
            if context:
                payload["system"] = f"VectorHunt AI Context: {json.dumps(context)}"
            
            async with self.session.post(f"{self.base_url}/messages", 
                                       headers=headers, json=payload) as response:
                result = await response.json()
                
                if response.status == 200:
                    return {
                        "success": True,
                        "response": result["content"][0]["text"],
                        "provider": "claude",
                        "model": self.model,
                        "usage": result.get("usage", {})
                    }
                else:
                    return {
                        "success": False,
                        "error": result.get("error", {}).get("message", "Unknown error"),
                        "provider": "claude"
                    }
                    
        except Exception as e:
            self.logger.error(f"Claude message failed: {e}")
            return {"success": False, "error": str(e), "provider": "claude"}
    
    async def stream_message(self, message: str, context: Dict[str, Any] = None) -> AsyncGenerator[str, None]:
        """Stream message for real-time updates"""
        try:
            headers = {
                "x-api-key": self.api_key,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json"
            }
            
            payload = {
                "model": self.model,
                "max_tokens": 4096,
                "stream": True,
                "messages": [{"role": "user", "content": message}]
            }
            
            if context:
                payload["system"] = f"VectorHunt AI Context: {json.dumps(context)}"
            
            async with self.session.post(f"{self.base_url}/messages", 
                                       headers=headers, json=payload) as response:
                async for line in response.content:
                    if line:
                        try:
                            line_str = line.decode().strip()
                            if line_str.startswith("data: "):
                                data_str = line_str[6:]
                                if data_str != "[DONE]":
                                    data = json.loads(data_str)
                                    if data.get("type") == "content_block_delta":
                                        yield data["delta"]["text"]
                        except:
                            continue
                            
        except Exception as e:
            self.logger.error(f"Claude streaming failed: {e}")
            yield f"Error: {str(e)}"
    
    async def get_capabilities(self) -> List[str]:
        """Get Claude capabilities"""
        return [
            "text_generation",
            "code_analysis", 
            "vulnerability_assessment",
            "exploit_generation",
            "security_recommendations",
            "streaming_support",
            "tool_calling"
        ]


class OpenAIAdapter(BaseMCPAdapter):
    """OpenAI ChatGPT MCP adapter with streaming support"""
    
    def __init__(self):
        super().__init__("openai")
        self.api_key = config.ai.openai_api_key
        self.base_url = "https://api.openai.com/v1"
        self.session = None
        self.model = "gpt-4"
    
    async def initialize(self) -> bool:
        """Initialize OpenAI adapter"""
        try:
            if not self.api_key or self.api_key == "your_openai_api_key_here":
                self.logger.warning("OpenAI API key not configured - skipping")
                return False
            
            self.session = aiohttp.ClientSession()
            
            # Test connection
            headers = {
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json"
            }
            
            async with self.session.get(f"{self.base_url}/models", headers=headers) as response:
                if response.status == 200:
                    self.logger.info("OpenAI adapter initialized successfully")
                    return True
                else:
                    self.logger.error(f"OpenAI API connection failed: {response.status}")
                    return False
                    
        except Exception as e:
            self.logger.error(f"Failed to initialize OpenAI adapter: {e}")
            return False
    
    async def send_message(self, message: str, context: Dict[str, Any] = None) -> Dict[str, Any]:
        """Send message to OpenAI"""
        try:
            headers = {
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json"
            }
            
            messages = [{"role": "user", "content": message}]
            
            if context:
                messages.insert(0, {
                    "role": "system",
                    "content": f"VectorHunt AI Security Context: {json.dumps(context)}"
                })
            
            payload = {
                "model": self.model,
                "messages": messages,
                "max_tokens": 4096,
                "temperature": 0.1
            }
            
            async with self.session.post(f"{self.base_url}/chat/completions", 
                                       headers=headers, json=payload) as response:
                result = await response.json()
                
                if response.status == 200:
                    return {
                        "success": True,
                        "response": result["choices"][0]["message"]["content"],
                        "provider": "openai",
                        "model": self.model,
                        "usage": result.get("usage", {})
                    }
                else:
                    return {
                        "success": False,
                        "error": result.get("error", {}).get("message", "Unknown error"),
                        "provider": "openai"
                    }
                    
        except Exception as e:
            self.logger.error(f"OpenAI message failed: {e}")
            return {"success": False, "error": str(e), "provider": "openai"}
    
    async def stream_message(self, message: str, context: Dict[str, Any] = None) -> AsyncGenerator[str, None]:
        """Stream message for real-time updates"""
        try:
            headers = {
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json"
            }
            
            messages = [{"role": "user", "content": message}]
            if context:
                messages.insert(0, {
                    "role": "system", 
                    "content": f"VectorHunt AI Security Context: {json.dumps(context)}"
                })
            
            payload = {
                "model": self.model,
                "messages": messages,
                "max_tokens": 4096,
                "temperature": 0.1,
                "stream": True
            }
            
            async with self.session.post(f"{self.base_url}/chat/completions", 
                                       headers=headers, json=payload) as response:
                async for line in response.content:
                    if line:
                        try:
                            line_str = line.decode().strip()
                            if line_str.startswith("data: "):
                                data_str = line_str[6:]
                                if data_str != "[DONE]":
                                    data = json.loads(data_str)
                                    if data["choices"][0]["delta"].get("content"):
                                        yield data["choices"][0]["delta"]["content"]
                        except:
                            continue
                            
        except Exception as e:
            self.logger.error(f"OpenAI streaming failed: {e}")
            yield f"Error: {str(e)}"
    
    async def get_capabilities(self) -> List[str]:
        """Get OpenAI capabilities"""
        return [
            "text_generation",
            "code_analysis",
            "vulnerability_assessment", 
            "exploit_generation",
            "security_recommendations",
            "streaming_support",
            "function_calling"
        ]


class GeminiAdapter(BaseMCPAdapter):
    """Google Gemini MCP adapter with streaming support"""
    
    def __init__(self):
        super().__init__("gemini")
        self.api_key = config.ai.gemini_api_key
        self.base_url = "https://generativelanguage.googleapis.com/v1beta"
        self.session = None
        self.model = "gemini-pro"
    
    async def initialize(self) -> bool:
        """Initialize Gemini adapter"""
        try:
            if not self.api_key:
                self.logger.error("Gemini API key not configured")
                return False
            
            self.session = aiohttp.ClientSession()
            
            # Test connection
            test_url = f"{self.base_url}/models?key={self.api_key}"
            async with self.session.get(test_url) as response:
                if response.status == 200:
                    self.logger.info("Gemini adapter initialized successfully")
                    return True
                else:
                    self.logger.error(f"Gemini API connection failed: {response.status}")
                    return False
                    
        except Exception as e:
            self.logger.error(f"Failed to initialize Gemini adapter: {e}")
            return False
    
    async def send_message(self, message: str, context: Dict[str, Any] = None) -> Dict[str, Any]:
        """
        Send message to Gemini, with support for multi-turn conversations and function calling.
        """
        try:
            url = f"{self.base_url}/models/{self.model}:generateContent?key={self.api_key}"
            
            # --- New multi-turn and function calling logic ---
            contents = []
            if context and "history" in context:
                contents.extend(context["history"])

            # Add the current user message
            contents.append({"role": "user", "parts": [{"text": message}]})

            # If there's a tool result to send back, format it correctly
            if context and "tool_response" in context:
                tool_response = context["tool_response"]
                # This is the fix: the key for the result must be "response"
                function_response_part = {
                    "functionResponse": {
                        "name": tool_response["name"],
                        "response": {
                            "content": tool_response["result"]
                        }
                    }
                }
                contents.append({"role": "function", "parts": [function_response_part]})

            payload = {
                "contents": contents,
                "generationConfig": {
                    "temperature": 0.1,
                    "maxOutputTokens": 8192 # Increased for complex responses
                }
            }
            
            # Add tools definition if provided
            if context and "tools" in context:
                payload["tools"] = context["tools"]
            # --- End of new logic ---

            async with self.session.post(url, json=payload) as response:
                result = await response.json()
                
                if response.status == 200:
                    # Check for function call in response
                    first_candidate = result.get("candidates", [{}])[0]
                    first_part = first_candidate.get("content", {}).get("parts", [{}])[0]

                    if "functionCall" in first_part:
                        return {
                            "success": True,
                            "function_call": first_part["functionCall"],
                            "provider": "gemini",
                            "model": self.model
                        }
                    else:
                        return {
                            "success": True,
                            "response": first_part.get("text", ""),
                            "provider": "gemini",
                            "model": self.model
                        }
                else:
                    self.logger.error(f"Gemini API error: {result}")
                    return {
                        "success": False,
                        "error": result.get("error", {}).get("message", "Unknown error"),
                        "provider": "gemini"
                    }
                    
        except Exception as e:
            self.logger.error(f"Gemini message failed: {e}")
            return {"success": False, "error": str(e), "provider": "gemini"}
    
    async def stream_message(self, message: str, context: Dict[str, Any] = None) -> AsyncGenerator[str, None]:
        """Stream message for real-time updates"""
        try:
            url = f"{self.base_url}/models/{self.model}:streamGenerateContent?key={self.api_key}"
            
            content = message
            if context:
                content = f"VectorHunt AI Security Context: {json.dumps(context)}\n\nQuery: {message}"
            
            payload = {
                "contents": [{"parts": [{"text": content}]}],
                "generationConfig": {
                    "temperature": 0.1,
                    "maxOutputTokens": 4096
                }
            }
            
            async with self.session.post(url, json=payload) as response:
                async for line in response.content:
                    if line:
                        try:
                            data = json.loads(line.decode().strip())
                            if "candidates" in data:
                                text = data["candidates"][0]["content"]["parts"][0]["text"]
                                yield text
                        except:
                            continue
                            
        except Exception as e:
            self.logger.error(f"Gemini streaming failed: {e}")
            yield f"Error: {str(e)}"
    
    async def get_capabilities(self) -> List[str]:
        """Get Gemini capabilities"""
        return [
            "text_generation",
            "code_analysis",
            "vulnerability_assessment",
            "security_recommendations",
            "streaming_support"
        ]


class LocalLlamaAdapter(BaseMCPAdapter):
    """Local Llama model adapter (Ollama/LM Studio)"""
    
    def __init__(self):
        super().__init__("local_llama")
        self.base_url = config.ai.local_llama_url or "http://localhost:11434"
        self.model_name = config.ai.local_llama_model or "llama3:8b"
        self.session = None
    
    async def initialize(self) -> bool:
        """Initialize local Llama adapter"""
        try:
            self.session = aiohttp.ClientSession()
            
            # Test connection to Ollama
            async with self.session.get(f"{self.base_url}/api/tags") as response:
                if response.status == 200:
                    models = await response.json()
                    available_models = [m["name"] for m in models.get("models", [])]
                    
                    if self.model_name in available_models:
                        self.logger.info(f"Local Llama adapter initialized: {self.model_name}")
                        return True
                    else:
                        self.logger.error(f"Model {self.model_name} not found. Available: {available_models}")
                        return False
                else:
                    self.logger.error(f"Ollama connection failed: {response.status}")
                    return False
                    
        except Exception as e:
            self.logger.error(f"Failed to initialize Local Llama adapter: {e}")
            return False
    
    async def send_message(self, message: str, context: Dict[str, Any] = None) -> Dict[str, Any]:
        """Send message to local Llama model"""
        try:
            prompt = message
            if context:
                prompt = f"VectorHunt AI Security Context: {json.dumps(context)}\n\nQuery: {message}"
            
            payload = {
                "model": self.model_name,
                "prompt": prompt,
                "stream": False,
                "format": "json",
                "options": {
                    "temperature": 0.1,
                    "top_p": 0.9,
                    "num_predict": 4096
                }
            }
            
            async with self.session.post(f"{self.base_url}/api/generate", 
                                       json=payload) as response:
                result = await response.json()
                
                if response.status == 200:
                    raw_response = result["response"]

                    try:
                        # Best-effort parsing of the model's response string as JSON
                        structured_data = json.loads(raw_response)
                        return {
                            "success": True,
                            "response": raw_response,
                            "structured_response": structured_data,
                            "provider": "local_llama",
                            "model": self.model_name
                        }
                    except json.JSONDecodeError:
                        # Model did not return a valid JSON string despite being asked to
                        self.logger.warning("LocalLlamaAdapter: Model failed to return valid JSON.")
                        return {
                            "success": True,
                            "response": raw_response,
                            "provider": "local_llama",
                            "model": self.model_name
                        }
                else:
                    return {
                        "success": False,
                        "error": "Local model request failed",
                        "provider": "local_llama"
                    }
                    
        except Exception as e:
            self.logger.error(f"Local Llama message failed: {e}")
            return {"success": False, "error": str(e), "provider": "local_llama"}
    
    async def stream_message(self, message: str, context: Dict[str, Any] = None) -> AsyncGenerator[str, None]:
        """Stream message for real-time updates"""
        try:
            prompt = message
            if context:
                prompt = f"VectorHunt AI Security Context: {json.dumps(context)}\n\nQuery: {message}"
            
            payload = {
                "model": self.model_name,
                "prompt": prompt,
                "stream": True,
                "options": {
                    "temperature": 0.1,
                    "top_p": 0.9,
                    "num_predict": 2048
                }
            }
            
            async with self.session.post(f"{self.base_url}/api/generate", 
                                       json=payload) as response:
                async for line in response.content:
                    if line:
                        try:
                            data = json.loads(line.decode().strip())
                            if "response" in data:
                                yield data["response"]
                        except:
                            continue
                            
        except Exception as e:
            self.logger.error(f"Local Llama streaming failed: {e}")
            yield f"Error: {str(e)}"
    
    async def get_capabilities(self) -> List[str]:
        """Get Local Llama capabilities"""
        return [
            "text_generation",
            "code_analysis",
            "vulnerability_assessment",
            "security_recommendations",
            "streaming_support",
            "offline_operation"
        ]


class CopilotAdapter(BaseMCPAdapter):
    """GitHub Copilot MCP adapter"""
    
    def __init__(self):
        super().__init__("copilot")
        self.session = None
        self.websocket = None
    
    async def initialize(self) -> bool:
        """Initialize Copilot adapter"""
        try:
            self.session = aiohttp.ClientSession()
            self.logger.info("Copilot adapter initialized (VS Code extension required)")
            return True
        except Exception as e:
            self.logger.error(f"Failed to initialize Copilot adapter: {e}")
            return False
    
    async def send_message(self, message: str, context: Dict[str, Any] = None) -> Dict[str, Any]:
        """Send message to Copilot (via VS Code extension)"""
        try:
            # This would integrate with VS Code Copilot extension
            # For now, return a placeholder response
            return {
                "success": True,
                "response": "Copilot integration requires VS Code extension setup",
                "provider": "copilot",
                "note": "Use VS Code with Copilot extension for full integration"
            }
        except Exception as e:
            return {"success": False, "error": str(e), "provider": "copilot"}
    
    async def stream_message(self, message: str, context: Dict[str, Any] = None) -> AsyncGenerator[str, None]:
        """Stream message for real-time updates"""
        yield "Copilot streaming requires VS Code extension integration"
    
    async def get_capabilities(self) -> List[str]:
        """Get Copilot capabilities"""
        return [
            "code_completion",
            "code_analysis",
            "security_suggestions",
            "ide_integration"
        ]


class MCPAdapterManager:
    """Manages multiple MCP adapters for different AI providers"""
    
    def __init__(self):
        self.adapters: Dict[str, BaseMCPAdapter] = {}
        self.active_adapter = None
        self.logger = get_logger("mcp_adapter_manager")
        
        # Initialize all available adapters
        self._initialize_adapters()
    
    def _initialize_adapters(self):
        """Initialize all available adapters"""
        # Claude adapter
        if config.ai.anthropic_api_key:
            self.adapters["claude"] = ClaudeAdapter()
        
        # OpenAI adapter
        if config.ai.openai_api_key:
            self.adapters["openai"] = OpenAIAdapter()
        
        # Gemini adapter
        if hasattr(config.ai, 'gemini_api_key') and config.ai.gemini_api_key:
            self.adapters["gemini"] = GeminiAdapter()
        
        # Local Llama adapter
        self.adapters["local_llama"] = LocalLlamaAdapter()
        
        # Copilot adapter
        self.adapters["copilot"] = CopilotAdapter()
    
    async def initialize_all(self) -> Dict[str, bool]:
        """Initialize all adapters"""
        results = {}
        
        for name, adapter in self.adapters.items():
            try:
                results[name] = await adapter.initialize()
                if results[name]:
                    self.logger.info(f"✅ {name} adapter initialized successfully")
                    if not self.active_adapter:
                        self.active_adapter = name
                else:
                    self.logger.warning(f"❌ {name} adapter initialization failed")
            except Exception as e:
                self.logger.error(f"Error initializing {name} adapter: {e}")
                results[name] = False
        
        return results
    
    async def send_to_provider(self, provider: str, message: str, 
                              context: Dict[str, Any] = None) -> Dict[str, Any]:
        """Send message to specific provider"""
        if provider not in self.adapters:
            return {"success": False, "error": f"Provider {provider} not available"}
        
        adapter = self.adapters[provider]
        return await adapter.send_message(message, context)
    
    async def stream_to_provider(self, provider: str, message: str, 
                                context: Dict[str, Any] = None) -> AsyncGenerator[str, None]:
        """Stream message to specific provider"""
        if provider not in self.adapters:
            yield f"Error: Provider {provider} not available"
            return
        
        adapter = self.adapters[provider]
        async for chunk in adapter.stream_message(message, context):
            yield chunk
    
    async def broadcast_message(self, message: str, context: Dict[str, Any] = None) -> Dict[str, Any]:
        """Send message to all available providers"""
        results = {}
        
        for name, adapter in self.adapters.items():
            try:
                results[name] = await adapter.send_message(message, context)
            except Exception as e:
                results[name] = {"success": False, "error": str(e)}
        
        return results
    
    def get_available_providers(self) -> List[str]:
        """Get list of available providers"""
        return list(self.adapters.keys())
    
    async def get_all_capabilities(self) -> Dict[str, List[str]]:
        """Get capabilities for all providers"""
        capabilities = {}
        
        for name, adapter in self.adapters.items():
            try:
                capabilities[name] = await adapter.get_capabilities()
            except Exception as e:
                capabilities[name] = [f"Error: {str(e)}"]
        
        return capabilities


# Global adapter manager
adapter_manager = MCPAdapterManager()