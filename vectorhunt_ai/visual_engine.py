"""
Visual Engine for VectorHunt AI - Advanced UI/UX Management System.
Provides sophisticated theming, responsive design, and interactive components.
Enhanced with Modern Visual Engine features for beautiful output formatting.
"""

import json
import os
import time
from typing import Dict, Any, List, Optional, Tuple, Union
from dataclasses import dataclass, asdict
from pathlib import Path
from jinja2 import Environment, FileSystemLoader, select_autoescape
from enum import Enum


@dataclass
class ColorPalette:
    """Color palette configuration for themes."""
    primary: str = "#2563eb"
    secondary: str = "#64748b"
    accent: str = "#06b6d4"
    success: str = "#10b981"
    warning: str = "#f59e0b"
    error: str = "#ef4444"
    background: str = "#ffffff"
    surface: str = "#f8fafc"
    text_primary: str = "#1e293b"
    text_secondary: str = "#64748b"
    border: str = "#e2e8f0"


@dataclass
class Typography:
    """Typography configuration."""
    font_family_primary: str = "'Inter', -apple-system, BlinkMacSystemFont, sans-serif"
    font_family_mono: str = "'JetBrains Mono', 'Fira Code', monospace"
    font_size_xs: str = "0.75rem"
    font_size_sm: str = "0.875rem"
    font_size_base: str = "1rem"
    font_size_lg: str = "1.125rem"
    font_size_xl: str = "1.25rem"
    font_size_2xl: str = "1.5rem"
    font_size_3xl: str = "1.875rem"
    font_size_4xl: str = "2.25rem"
    line_height_tight: str = "1.25"
    line_height_normal: str = "1.5"
    line_height_relaxed: str = "1.75"


@dataclass
class Spacing:
    """Spacing system configuration."""
    xs: str = "0.25rem"
    sm: str = "0.5rem"
    md: str = "1rem"
    lg: str = "1.5rem"
    xl: str = "2rem"
    xxl: str = "3rem"
    xxxl: str = "4rem"


@dataclass
class Theme:
    """Complete theme configuration."""
    name: str
    colors: ColorPalette
    typography: Typography
    spacing: Spacing
    border_radius: str = "0.5rem"
    shadow_sm: str = "0 1px 2px 0 rgb(0 0 0 / 0.05)"
    shadow_md: str = "0 4px 6px -1px rgb(0 0 0 / 0.1)"
    shadow_lg: str = "0 10px 15px -3px rgb(0 0 0 / 0.1)"
    transition_fast: str = "150ms ease-in-out"
    transition_normal: str = "300ms ease-in-out"
    transition_slow: str = "500ms ease-in-out"


class ThemeManager:
    """Manages themes and visual configurations."""
    
    def __init__(self):
        self.themes: Dict[str, Theme] = {}
        self.current_theme = "default"
        self._load_default_themes()
    
    def _load_default_themes(self) -> None:
        """Load default themes."""
        # Default light theme
        self.themes["default"] = Theme(
            name="default",
            colors=ColorPalette(),
            typography=Typography(),
            spacing=Spacing()
        )
        
        # Dark theme
        dark_colors = ColorPalette(
            primary="#3b82f6",
            secondary="#6b7280",
            accent="#06b6d4",
            success="#10b981",
            warning="#f59e0b",
            error="#ef4444",
            background="#0f172a",
            surface="#1e293b",
            text_primary="#f1f5f9",
            text_secondary="#94a3b8",
            border="#334155"
        )
        
        self.themes["dark"] = Theme(
            name="dark",
            colors=dark_colors,
            typography=Typography(),
            spacing=Spacing()
        )
        
        # High contrast theme for accessibility
        hc_colors = ColorPalette(
            primary="#000000",
            secondary="#666666",
            accent="#0066cc",
            success="#008000",
            warning="#ff8c00",
            error="#cc0000",
            background="#ffffff",
            surface="#f5f5f5",
            text_primary="#000000",
            text_secondary="#333333",
            border="#000000"
        )
        
        self.themes["high_contrast"] = Theme(
            name="high_contrast",
            colors=hc_colors,
            typography=Typography(),
            spacing=Spacing()
        )
    
    def get_theme(self, theme_name: str = None) -> Theme:
        """Get theme by name or current theme."""
        theme_name = theme_name or self.current_theme
        return self.themes.get(theme_name, self.themes["default"])
    
    def set_theme(self, theme_name: str) -> bool:
        """Set current theme."""
        if theme_name in self.themes:
            self.current_theme = theme_name
            return True
        return False
    
    def register_theme(self, theme: Theme) -> None:
        """Register a new theme."""
        self.themes[theme.name] = theme
    
    def generate_css_variables(self, theme_name: str = None) -> str:
        """Generate CSS custom properties for theme."""
        theme = self.get_theme(theme_name)
        
        css_vars = [":root {"]
        
        # Colors
        for key, value in asdict(theme.colors).items():
            css_vars.append(f"  --color-{key.replace('_', '-')}: {value};")
        
        # Typography
        for key, value in asdict(theme.typography).items():
            css_vars.append(f"  --{key.replace('_', '-')}: {value};")
        
        # Spacing
        for key, value in asdict(theme.spacing).items():
            css_vars.append(f"  --spacing-{key}: {value};")
        
        # Other properties
        css_vars.extend([
            f"  --border-radius: {theme.border_radius};",
            f"  --shadow-sm: {theme.shadow_sm};",
            f"  --shadow-md: {theme.shadow_md};",
            f"  --shadow-lg: {theme.shadow_lg};",
            f"  --transition-fast: {theme.transition_fast};",
            f"  --transition-normal: {theme.transition_normal};",
            f"  --transition-slow: {theme.transition_slow};"
        ])
        
        css_vars.append("}")
        
        return "\n".join(css_vars)


class ModernVisualEngine:
    """Beautiful, modern output formatting with animations and colors"""

    @staticmethod
    def create_banner() -> str:
        """Create an animated banner for VectorHunt AI"""
        banner = """
╔══════════════════════════════════════════════════════════════════════════════════════╗
║                          🔥 VECTORHUNT AI - ENHANCED EDITION 🔥                          ║
║                                                                                      ║
║  🔍 Intelligent Reconnaissance     📊 Advanced Analytics & Reporting                 ║
║  🛡️  Enterprise-Grade Testing      🤖 Multi-AI Provider Support                      ║
║  ⚡ Real-Time Vulnerability Streaming  🎯 Bug Bounty Optimization                     ║
║                                                                                      ║
║  Compatible with: Claude • ChatGPT • Copilot • Gemini • Local Models                 ║
╚══════════════════════════════════════════════════════════════════════════════════════╝
        """
        return banner

    @staticmethod
    def create_progress_bar(current: int, total: int, width: int = 50, tool: str = "") -> str:
        """Create a progress bar with tool information"""
        if total == 0:
            return ""

        percentage = (current / total) * 100
        filled = int(width * current / total)
        bar = "█" * filled + "░" * (width - filled)

        tool_info = f" [{tool}]" if tool else ""
        return f"\r🔄 Progress{tool_info}: [{bar}] {percentage:.1f}% ({current}/{total})"

    @staticmethod
    def render_progress_bar(progress: float, width: int = 40, style: str = 'cyber') -> str:
        """Render a progress bar with different styles"""
        filled = int(width * progress / 100)
        empty = width - filled

        if style == 'cyber':
            bar = "█" * filled + "░" * empty
            return f"[{bar}] {progress:.1f}%"
        elif style == 'minimal':
            bar = "■" * filled + "□" * empty
            return f"[{bar}] {progress:.1f}%"
        else:
            bar = "=" * filled + " " * empty
            return f"[{bar}] {progress:.1f}%"

    @staticmethod
    def create_live_dashboard(processes: Dict[int, Dict[str, Any]]) -> str:
        """Create a live dashboard showing active processes"""
        if not processes:
            return "📊 No active processes"

        dashboard = ["🚀 ACTIVE PROCESSES DASHBOARD", "=" * 50]

        for pid, info in processes.items():
            status_icon = {
                "running": "🟢",
                "completed": "✅",
                "failed": "❌",
                "paused": "⏸️"
            }.get(info.get("status", "unknown"), "❓")

            progress = info.get("progress", 0)
            tool = info.get("tool", "Unknown")
            target = info.get("target", "N/A")
            elapsed = info.get("elapsed", 0)

            dashboard.append(f"{status_icon} PID {pid}: {tool} → {target}")
            dashboard.append(f"   Progress: {ModernVisualEngine.render_progress_bar(progress)}")
            dashboard.append(f"   Elapsed: {elapsed:.1f}s")

        return "\n".join(dashboard)

    @staticmethod
    def format_vulnerability_card(vuln_data: Dict[str, Any]) -> str:
        """Format vulnerability data as a beautiful card"""
        severity_colors = {
            "critical": "🔴",
            "high": "🟠",
            "medium": "🟡",
            "low": "🟢",
            "info": "🔵"
        }

        severity = vuln_data.get("severity", "unknown").lower()
        color = severity_colors.get(severity, "⚪")

        card = f"""
╔══════════════════════════════════════════════════════════════════════════════╗
║ {color} VULNERABILITY FOUND: {vuln_data.get('name', 'Unknown')} {color}
╠══════════════════════════════════════════════════════════════════════════════╣
║ 📍 Location: {vuln_data.get('url', 'N/A')}
║ 🎯 Severity: {severity.upper()}
║ 📝 Description: {vuln_data.get('description', 'N/A')[:100]}...
║ 🔧 Solution: {vuln_data.get('solution', 'N/A')[:100]}...
║ 📊 CVSS: {vuln_data.get('cvss', 'N/A')}
╚══════════════════════════════════════════════════════════════════════════════╝
        """
        return card.strip()

    @staticmethod
    def format_error_card(error_type: str, tool_name: str, error_message: str, recovery_action: str = "") -> str:
        """Format error information as a card"""
        card = f"""
╔══════════════════════════════════════════════════════════════════════════════╗
║ ❌ ERROR ENCOUNTERED
╠══════════════════════════════════════════════════════════════════════════════╣
║ 🛠️  Tool: {tool_name}
║ 📋 Type: {error_type}
║ 💬 Message: {error_message}
{f"║ 🔄 Recovery: {recovery_action}" if recovery_action else ""}
╚══════════════════════════════════════════════════════════════════════════════╝
        """
        return card.strip()

    @staticmethod
    def format_tool_status(tool_name: str, status: str, target: str = "", progress: float = 0.0) -> str:
        """Format tool execution status"""
        status_icons = {
            "starting": "🚀",
            "running": "⚡",
            "completed": "✅",
            "failed": "❌",
            "paused": "⏸️"
        }

        icon = status_icons.get(status.lower(), "❓")
        progress_bar = ModernVisualEngine.render_progress_bar(progress) if progress > 0 else ""

        return f"{icon} {tool_name}: {status.upper()} {f'→ {target}' if target else ''} {progress_bar}"

    @staticmethod
    def format_highlighted_text(text: str, highlight_type: str = "RED") -> str:
        """Format text with highlighting"""
        colors = {
            "RED": "\033[91m",
            "GREEN": "\033[92m",
            "YELLOW": "\033[93m",
            "BLUE": "\033[94m",
            "PURPLE": "\033[95m",
            "CYAN": "\033[96m",
            "RESET": "\033[0m"
        }

        color_code = colors.get(highlight_type.upper(), colors["RESET"])
        return f"{color_code}{text}{colors['RESET']}"

    @staticmethod
    def format_vulnerability_severity(severity: str, count: int = 0) -> str:
        """Format severity with appropriate styling"""
        severity_colors = {
            "critical": "🔴 CRITICAL",
            "high": "🟠 HIGH",
            "medium": "🟡 MEDIUM",
            "low": "🟢 LOW",
            "info": "🔵 INFO"
        }

        color = severity_colors.get(severity.lower(), "⚪ UNKNOWN")
        count_str = f" ({count})" if count > 0 else ""
        return f"{color}{count_str}"

    @staticmethod
    def create_section_header(title: str, icon: str = "🔥", color: str = "FIRE_RED") -> str:
        """Create a section header with styling"""
        width = 80
        padding = (width - len(title) - 4) // 2  # 4 for icon and spaces
        header = "=" * width
        title_line = f"{'=' * padding} {icon} {title} {icon} {'=' * padding}"

        return f"\n{header}\n{title_line}\n{header}"

    @staticmethod
    def format_command_execution(command: str, status: str, duration: float = 0.0) -> str:
        """Format command execution information"""
        status_icon = "✅" if status.lower() == "success" else "❌"
        duration_str = f" ({duration:.2f}s)" if duration > 0 else ""

        return f"{status_icon} Command: {command}\n   Status: {status.upper()}{duration_str}"


class ComponentLibrary:
    """Component library for consistent UI elements."""

    def __init__(self, theme_manager: ThemeManager):
        self.theme_manager = theme_manager
        self.components = {}
        self._register_components()
    
    def _register_components(self) -> None:
        """Register default components."""
        self.components.update({
            "button": self._button_component,
            "card": self._card_component,
            "alert": self._alert_component,
            "progress": self._progress_component,
            "table": self._table_component,
            "modal": self._modal_component,
            "sidebar": self._sidebar_component,
            "header": self._header_component,
            "dashboard": self._dashboard_component
        })
    
    def _button_component(self, **kwargs) -> str:
        """Generate button component HTML."""
        variant = kwargs.get('variant', 'primary')
        size = kwargs.get('size', 'md')
        disabled = kwargs.get('disabled', False)
        icon = kwargs.get('icon', '')
        text = kwargs.get('text', 'Button')
        
        classes = [
            "inline-flex items-center justify-center",
            "font-medium rounded-lg transition-all duration-200",
            "focus:outline-none focus:ring-2 focus:ring-offset-2"
        ]
        
        # Size classes
        size_classes = {
            'sm': "px-3 py-1.5 text-sm",
            'md': "px-4 py-2 text-base",
            'lg': "px-6 py-3 text-lg"
        }
        classes.append(size_classes.get(size, size_classes['md']))
        
        # Variant classes
        variant_classes = {
            'primary': "bg-blue-600 text-white hover:bg-blue-700 focus:ring-blue-500",
            'secondary': "bg-gray-200 text-gray-900 hover:bg-gray-300 focus:ring-gray-500",
            'danger': "bg-red-600 text-white hover:bg-red-700 focus:ring-red-500",
            'success': "bg-green-600 text-white hover:bg-green-700 focus:ring-green-500"
        }
        classes.append(variant_classes.get(variant, variant_classes['primary']))
        
        if disabled:
            classes.append("opacity-50 cursor-not-allowed")
        
        icon_html = f'<i class="lucide-{icon} w-4 h-4 mr-2"></i>' if icon else ''
        
        return f'''
        <button class="{' '.join(classes)}" {'disabled' if disabled else ''}>
            {icon_html}{text}
        </button>
        '''
    
    def _card_component(self, **kwargs) -> str:
        """Generate card component HTML."""
        title = kwargs.get('title', '')
        content = kwargs.get('content', '')
        footer = kwargs.get('footer', '')
        
        return f'''
        <div class="bg-white rounded-lg shadow-md border border-gray-200 overflow-hidden">
            {f'<div class="px-6 py-4 border-b border-gray-200"><h3 class="text-lg font-semibold text-gray-900">{title}</h3></div>' if title else ''}
            <div class="px-6 py-4">
                {content}
            </div>
            {f'<div class="px-6 py-3 bg-gray-50 border-t border-gray-200">{footer}</div>' if footer else ''}
        </div>
        '''
    
    def _alert_component(self, **kwargs) -> str:
        """Generate alert component HTML."""
        type_variant = kwargs.get('type', 'info')
        message = kwargs.get('message', '')
        dismissible = kwargs.get('dismissible', False)
        
        type_classes = {
            'info': "bg-blue-50 border-blue-200 text-blue-800",
            'success': "bg-green-50 border-green-200 text-green-800",
            'warning': "bg-yellow-50 border-yellow-200 text-yellow-800",
            'error': "bg-red-50 border-red-200 text-red-800"
        }
        
        classes = f"border rounded-lg p-4 {type_classes.get(type_variant, type_classes['info'])}"
        
        dismiss_btn = '''
        <button class="ml-auto -mx-1.5 -my-1.5 rounded-lg p-1.5 hover:bg-gray-100 focus:ring-2 focus:ring-gray-300">
            <i class="lucide-x w-4 h-4"></i>
        </button>
        ''' if dismissible else ''
        
        return f'''
        <div class="{classes}">
            <div class="flex items-center">
                <div class="flex-1">{message}</div>
                {dismiss_btn}
            </div>
        </div>
        '''
    
    def _progress_component(self, **kwargs) -> str:
        """Generate progress bar component."""
        value = kwargs.get('value', 0)
        max_value = kwargs.get('max', 100)
        label = kwargs.get('label', '')
        
        percentage = (value / max_value) * 100 if max_value > 0 else 0
        
        return f'''
        <div class="w-full">
            {f'<div class="flex justify-between mb-1"><span class="text-sm font-medium text-gray-700">{label}</span><span class="text-sm text-gray-500">{percentage:.1f}%</span></div>' if label else ''}
            <div class="w-full bg-gray-200 rounded-full h-2">
                <div class="bg-blue-600 h-2 rounded-full transition-all duration-300" style="width: {percentage}%"></div>
            </div>
        </div>
        '''
    
    def _table_component(self, **kwargs) -> str:
        """Generate table component HTML."""
        headers = kwargs.get('headers', [])
        rows = kwargs.get('rows', [])
        
        header_html = ''.join([f'<th class="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">{header}</th>' for header in headers])
        
        rows_html = []
        for i, row in enumerate(rows):
            row_class = "bg-white" if i % 2 == 0 else "bg-gray-50"
            cells = ''.join([f'<td class="px-6 py-4 whitespace-nowrap text-sm text-gray-900">{cell}</td>' for cell in row])
            rows_html.append(f'<tr class="{row_class}">{cells}</tr>')
        
        return f'''
        <div class="overflow-hidden shadow ring-1 ring-black ring-opacity-5 rounded-lg">
            <table class="min-w-full divide-y divide-gray-300">
                <thead class="bg-gray-50">
                    <tr>{header_html}</tr>
                </thead>
                <tbody class="divide-y divide-gray-200">
                    {''.join(rows_html)}
                </tbody>
            </table>
        </div>
        '''
    
    def _modal_component(self, **kwargs) -> str:
        """Generate modal component HTML."""
        title = kwargs.get('title', 'Modal')
        content = kwargs.get('content', '')
        size = kwargs.get('size', 'md')
        
        size_classes = {
            'sm': "max-w-md",
            'md': "max-w-lg",
            'lg': "max-w-2xl",
            'xl': "max-w-4xl"
        }
        
        return f'''
        <div class="fixed inset-0 z-50 overflow-y-auto" aria-labelledby="modal-title" role="dialog" aria-modal="true">
            <div class="flex items-end justify-center min-h-screen pt-4 px-4 pb-20 text-center sm:block sm:p-0">
                <div class="fixed inset-0 bg-gray-500 bg-opacity-75 transition-opacity" aria-hidden="true"></div>
                <span class="hidden sm:inline-block sm:align-middle sm:h-screen" aria-hidden="true">&#8203;</span>
                <div class="inline-block align-bottom bg-white rounded-lg text-left overflow-hidden shadow-xl transform transition-all sm:my-8 sm:align-middle {size_classes.get(size, size_classes['md'])} sm:w-full">
                    <div class="bg-white px-4 pt-5 pb-4 sm:p-6 sm:pb-4">
                        <div class="sm:flex sm:items-start">
                            <div class="mt-3 text-center sm:mt-0 sm:text-left w-full">
                                <h3 class="text-lg leading-6 font-medium text-gray-900" id="modal-title">{title}</h3>
                                <div class="mt-4">
                                    {content}
                                </div>
                            </div>
                        </div>
                    </div>
                    <div class="bg-gray-50 px-4 py-3 sm:px-6 sm:flex sm:flex-row-reverse">
                        <button type="button" class="w-full inline-flex justify-center rounded-md border border-transparent shadow-sm px-4 py-2 bg-blue-600 text-base font-medium text-white hover:bg-blue-700 focus:outline-none focus:ring-2 focus:ring-offset-2 focus:ring-blue-500 sm:ml-3 sm:w-auto sm:text-sm">
                            Confirm
                        </button>
                        <button type="button" class="mt-3 w-full inline-flex justify-center rounded-md border border-gray-300 shadow-sm px-4 py-2 bg-white text-base font-medium text-gray-700 hover:bg-gray-50 focus:outline-none focus:ring-2 focus:ring-offset-2 focus:ring-indigo-500 sm:mt-0 sm:ml-3 sm:w-auto sm:text-sm">
                            Cancel
                        </button>
                    </div>
                </div>
            </div>
        </div>
        '''
    
    def _sidebar_component(self, **kwargs) -> str:
        """Generate sidebar navigation component."""
        items = kwargs.get('items', [])
        
        nav_items = []
        for item in items:
            active_class = "bg-blue-100 border-blue-500 text-blue-700" if item.get('active') else "border-transparent text-gray-600 hover:bg-gray-50 hover:border-gray-300 hover:text-gray-800"
            icon = f'<i class="lucide-{item.get("icon", "circle")} w-5 h-5 mr-3"></i>' if item.get('icon') else ''
            
            nav_items.append(f'''
            <a href="{item.get('href', '#')}" class="group border-l-4 {active_class} py-2 px-3 flex items-center text-sm font-medium">
                {icon}
                {item.get('label', 'Item')}
            </a>
            ''')
        
        return f'''
        <div class="flex flex-col w-64 bg-white border-r border-gray-200">
            <div class="flex items-center h-16 px-4 border-b border-gray-200">
                <h1 class="text-xl font-bold text-gray-900">VectorHunt AI</h1>
            </div>
            <nav class="mt-5 flex-1 px-2 space-y-1">
                {''.join(nav_items)}
            </nav>
        </div>
        '''
    
    def _header_component(self, **kwargs) -> str:
        """Generate header component HTML."""
        title = kwargs.get('title', 'VectorHunt AI')
        user_name = kwargs.get('user_name', 'Admin')
        
        return f'''
        <header class="bg-white shadow-sm border-b border-gray-200">
            <div class="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
                <div class="flex justify-between items-center py-4">
                    <div class="flex items-center">
                        <h1 class="text-2xl font-bold text-gray-900">{title}</h1>
                    </div>
                    <div class="flex items-center space-x-4">
                        <button class="p-2 rounded-md text-gray-400 hover:text-gray-500 hover:bg-gray-100">
                            <i class="lucide-bell w-5 h-5"></i>
                        </button>
                        <div class="relative">
                            <button class="flex items-center text-sm rounded-full focus:outline-none focus:ring-2 focus:ring-offset-2 focus:ring-blue-500">
                                <img class="h-8 w-8 rounded-full" src="https://ui-avatars.com/api/?name={user_name}&background=2563eb&color=fff" alt="User avatar">
                                <span class="ml-2 text-gray-700">{user_name}</span>
                            </button>
                        </div>
                    </div>
                </div>
            </div>
        </header>
        '''
    
    def _dashboard_component(self, **kwargs) -> str:
        """Generate dashboard layout component."""
        stats = kwargs.get('stats', [])
        recent_scans = kwargs.get('recent_scans', [])
        
        stats_html = []
        for stat in stats:
            stats_html.append(f'''
            <div class="bg-white overflow-hidden shadow rounded-lg">
                <div class="p-5">
                    <div class="flex items-center">
                        <div class="flex-shrink-0">
                            <i class="lucide-{stat.get('icon', 'activity')} w-8 h-8 text-gray-400"></i>
                        </div>
                        <div class="ml-5 w-0 flex-1">
                            <dl>
                                <dt class="text-sm font-medium text-gray-500 truncate">{stat.get('label', 'Metric')}</dt>
                                <dd class="text-lg font-medium text-gray-900">{stat.get('value', '0')}</dd>
                            </dl>
                        </div>
                    </div>
                </div>
            </div>
            ''')
        
        return f'''
        <div class="space-y-6">
            <div class="grid grid-cols-1 gap-5 sm:grid-cols-2 lg:grid-cols-4">
                {''.join(stats_html)}
            </div>
            
            <div class="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <div class="bg-white shadow rounded-lg">
                    <div class="px-4 py-5 sm:p-6">
                        <h3 class="text-lg leading-6 font-medium text-gray-900">Recent Scans</h3>
                        <div class="mt-5">
                            <!-- Recent scans content -->
                        </div>
                    </div>
                </div>
                
                <div class="bg-white shadow rounded-lg">
                    <div class="px-4 py-5 sm:p-6">
                        <h3 class="text-lg leading-6 font-medium text-gray-900">Vulnerability Trends</h3>
                        <div class="mt-5">
                            <!-- Trends chart content -->
                        </div>
                    </div>
                </div>
            </div>
        </div>
        '''
    
    def render_component(self, component_name: str, **kwargs) -> str:
        """Render a component with given parameters."""
        if component_name in self.components:
            return self.components[component_name](**kwargs)
        return f"<!-- Component '{component_name}' not found -->"


class VisualEngine:
    """Main visual engine for VectorHunt AI platform."""

    def __init__(self, template_dir: str = "templates"):
        # Use absolute path to templates directory in project root
        project_root = Path(__file__).parent.parent
        self.template_dir = project_root / template_dir
        self.template_dir.mkdir(exist_ok=True)

        self.theme_manager = ThemeManager()
        self.component_library = ComponentLibrary(self.theme_manager)
        self.modern_engine = ModernVisualEngine()

        # Setup Jinja2 environment
        self.jinja_env = Environment(
            loader=FileSystemLoader(str(self.template_dir)),
            autoescape=select_autoescape(['html', 'xml'])
        )

        # Register custom filters and functions
        self._register_template_functions()

        # Generate default templates
        self._generate_default_templates()
    
    def _register_template_functions(self) -> None:
        """Register custom Jinja2 functions and filters."""
        self.jinja_env.globals['component'] = self.component_library.render_component
        self.jinja_env.globals['theme'] = self.theme_manager.get_theme
        self.jinja_env.globals['css_vars'] = self.theme_manager.generate_css_variables
        
        # Custom filters
        def format_severity(severity: str) -> str:
            colors = {
                'critical': 'text-red-600 bg-red-100',
                'high': 'text-orange-600 bg-orange-100',
                'medium': 'text-yellow-600 bg-yellow-100',
                'low': 'text-green-600 bg-green-100',
                'info': 'text-blue-600 bg-blue-100'
            }
            color_class = colors.get(severity.lower(), colors['info'])
            return f'<span class="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium {color_class}">{severity.upper()}</span>'
        
        self.jinja_env.filters['severity'] = format_severity
    
    def _generate_default_templates(self) -> None:
        """Generate default HTML templates."""
        templates = {
            "base.html": self._base_template(),
            "dashboard.html": self._dashboard_template(),
            "scan_results.html": self._scan_results_template(),
            "vulnerability_detail.html": self._vulnerability_detail_template(),
            "report.html": self._report_template()
        }
        
        for template_name, content in templates.items():
            template_path = self.template_dir / template_name
            with open(template_path, 'w', encoding='utf-8') as f:
                f.write(content)
    
    def _base_template(self) -> str:
        """Base HTML template."""
        return '''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{% block title %}VectorHunt AI{% endblock %}</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/lucide@latest/dist/umd/lucide.js">
    <style>
        {{ css_vars() }}
        
        .fade-in {
            animation: fadeIn 0.5s ease-in-out;
        }
        
        @keyframes fadeIn {
            from { opacity: 0; transform: translateY(10px); }
            to { opacity: 1; transform: translateY(0); }
        }
        
        .pulse-slow {
            animation: pulse 3s cubic-bezier(0.4, 0, 0.6, 1) infinite;
        }
        
        .gradient-bg {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
        }
    </style>
</head>
<body class="bg-gray-50 font-sans">
    <div class="min-h-screen flex">
        {% block sidebar %}
        {{ component('sidebar', items=[
            {'label': 'Dashboard', 'icon': 'home', 'href': '/', 'active': true},
            {'label': 'Scans', 'icon': 'search', 'href': '/scans'},
            {'label': 'Vulnerabilities', 'icon': 'shield-alert', 'href': '/vulnerabilities'},
            {'label': 'Reports', 'icon': 'file-text', 'href': '/reports'},
            {'label': 'Settings', 'icon': 'settings', 'href': '/settings'}
        ]) }}
        {% endblock %}
        
        <div class="flex-1 flex flex-col overflow-hidden">
            {% block header %}
            {{ component('header', title='VectorHunt AI', user_name='Security Admin') }}
            {% endblock %}
            
            <main class="flex-1 overflow-x-hidden overflow-y-auto bg-gray-50">
                <div class="container mx-auto px-6 py-8">
                    {% block content %}{% endblock %}
                </div>
            </main>
        </div>
    </div>
    
    <script>
        // Initialize Lucide icons
        lucide.createIcons();
        
        // Add interactive behaviors
        document.addEventListener('DOMContentLoaded', function() {
            // Fade in animations
            const elements = document.querySelectorAll('.fade-in');
            elements.forEach((el, index) => {
                setTimeout(() => {
                    el.style.opacity = '1';
                }, index * 100);
            });
        });
    </script>
    
    {% block scripts %}{% endblock %}
</body>
</html>'''
    
    def _dashboard_template(self) -> str:
        """Dashboard template."""
        return '''{% extends "base.html" %}

{% block title %}Dashboard - VectorHunt AI{% endblock %}

{% block content %}
<div class="fade-in">
    <div class="mb-8">
        <h1 class="text-3xl font-bold text-gray-900">Security Dashboard</h1>
        <p class="mt-2 text-gray-600">Monitor your security posture and recent activities</p>
    </div>
    
    {{ component('dashboard', stats=[
        {'label': 'Active Scans', 'value': '3', 'icon': 'activity'},
        {'label': 'Vulnerabilities Found', 'value': '127', 'icon': 'shield-alert'},
        {'label': 'Critical Issues', 'value': '8', 'icon': 'alert-triangle'},
        {'label': 'Scan Coverage', 'value': '94%', 'icon': 'target'}
    ]) }}
</div>
{% endblock %}'''
    
    def _scan_results_template(self) -> str:
        """Scan results template."""
        return '''{% extends "base.html" %}

{% block title %}Scan Results - VectorHunt AI{% endblock %}

{% block content %}
<div class="fade-in">
    <div class="mb-8">
        <h1 class="text-3xl font-bold text-gray-900">Scan Results</h1>
        <p class="mt-2 text-gray-600">Detailed vulnerability scan results and findings</p>
    </div>
    
    <div class="space-y-6">
        {% for scan in scans %}
        <div class="bg-white shadow rounded-lg">
            <div class="px-6 py-4 border-b border-gray-200">
                <div class="flex items-center justify-between">
                    <h3 class="text-lg font-medium text-gray-900">{{ scan.target }}</h3>
                    <span class="text-sm text-gray-500">{{ scan.timestamp }}</span>
                </div>
            </div>
            <div class="px-6 py-4">
                <div class="grid grid-cols-1 md:grid-cols-4 gap-4 mb-4">
                    <div class="text-center">
                        <div class="text-2xl font-bold text-red-600">{{ scan.critical }}</div>
                        <div class="text-sm text-gray-500">Critical</div>
                    </div>
                    <div class="text-center">
                        <div class="text-2xl font-bold text-orange-600">{{ scan.high }}</div>
                        <div class="text-sm text-gray-500">High</div>
                    </div>
                    <div class="text-center">
                        <div class="text-2xl font-bold text-yellow-600">{{ scan.medium }}</div>
                        <div class="text-sm text-gray-500">Medium</div>
                    </div>
                    <div class="text-center">
                        <div class="text-2xl font-bold text-green-600">{{ scan.low }}</div>
                        <div class="text-sm text-gray-500">Low</div>
                    </div>
                </div>
                
                {% if scan.vulnerabilities %}
                <div class="mt-4">
                    <h4 class="text-md font-medium text-gray-900 mb-2">Top Vulnerabilities</h4>
                    <div class="space-y-2">
                        {% for vuln in scan.vulnerabilities[:5] %}
                        <div class="flex items-center justify-between p-3 bg-gray-50 rounded-md">
                            <div class="flex-1">
                                <div class="text-sm font-medium text-gray-900">{{ vuln.name }}</div>
                                <div class="text-sm text-gray-500">{{ vuln.description[:100] }}...</div>
                            </div>
                            <div class="ml-4">
                                {{ vuln.severity | severity }}
                            </div>
                        </div>
                        {% endfor %}
                    </div>
                </div>
                {% endif %}
            </div>
        </div>
        {% endfor %}
    </div>
</div>
{% endblock %}'''
    
    def _vulnerability_detail_template(self) -> str:
        """Vulnerability detail template."""
        return '''{% extends "base.html" %}

{% block title %}{{ vulnerability.name }} - VectorHunt AI{% endblock %}

{% block content %}
<div class="fade-in">
    <div class="mb-8">
        <div class="flex items-center justify-between">
            <div>
                <h1 class="text-3xl font-bold text-gray-900">{{ vulnerability.name }}</h1>
                <p class="mt-2 text-gray-600">{{ vulnerability.description }}</p>
            </div>
            <div>
                {{ vulnerability.severity | severity }}
            </div>
        </div>
    </div>
    
    <div class="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div class="lg:col-span-2 space-y-6">
            {{ component('card', title='Technical Details', content=vulnerability.technical_details) }}
            
            {% if vulnerability.exploit_code %}
            {{ component('card', title='Proof of Concept', content='<pre class="bg-gray-100 p-4 rounded-md overflow-x-auto"><code>' + vulnerability.exploit_code + '</code></pre>') }}
            {% endif %}
            
            {{ component('card', title='Remediation', content=vulnerability.remediation) }}
        </div>
        
        <div class="space-y-6">
            {{ component('card', title='Vulnerability Info', content='
            <dl class="space-y-2">
                <div><dt class="font-medium">CVE ID:</dt><dd class="text-gray-600">' + (vulnerability.cve_id or 'N/A') + '</dd></div>
                <div><dt class="font-medium">CVSS Score:</dt><dd class="text-gray-600">' + (vulnerability.cvss_score or 'N/A') + '</dd></div>
                <div><dt class="font-medium">Category:</dt><dd class="text-gray-600">' + vulnerability.category + '</dd></div>
                <div><dt class="font-medium">Discovered:</dt><dd class="text-gray-600">' + vulnerability.discovered_at + '</dd></div>
            </dl>
            ') }}
            
            {% if vulnerability.references %}
            {{ component('card', title='References', content='
            <ul class="space-y-1">
                {% for ref in vulnerability.references %}
                <li><a href="' + ref + '" class="text-blue-600 hover:text-blue-800 text-sm" target="_blank">' + ref + '</a></li>
                {% endfor %}
            </ul>
            ') }}
            {% endif %}
        </div>
    </div>
</div>
{% endblock %}'''
    
    def _report_template(self) -> str:
        """Report template."""
        return '''{% extends "base.html" %}

{% block title %}Security Report - VectorHunt AI{% endblock %}

{% block content %}
<div class="fade-in">
    <div class="mb-8">
        <h1 class="text-3xl font-bold text-gray-900">Security Assessment Report</h1>
        <p class="mt-2 text-gray-600">Comprehensive security analysis and recommendations</p>
    </div>
    
    <div class="bg-white shadow rounded-lg mb-6">
        <div class="px-6 py-4 border-b border-gray-200">
            <h2 class="text-xl font-semibold text-gray-900">Executive Summary</h2>
        </div>
        <div class="px-6 py-4">
            <div class="grid grid-cols-1 md:grid-cols-4 gap-4 mb-6">
                <div class="text-center p-4 bg-red-50 rounded-lg">
                    <div class="text-3xl font-bold text-red-600">{{ report.critical_count }}</div>
                    <div class="text-sm text-gray-600">Critical</div>
                </div>
                <div class="text-center p-4 bg-orange-50 rounded-lg">
                    <div class="text-3xl font-bold text-orange-600">{{ report.high_count }}</div>
                    <div class="text-sm text-gray-600">High</div>
                </div>
                <div class="text-center p-4 bg-yellow-50 rounded-lg">
                    <div class="text-3xl font-bold text-yellow-600">{{ report.medium_count }}</div>
                    <div class="text-sm text-gray-600">Medium</div>
                </div>
                <div class="text-center p-4 bg-green-50 rounded-lg">
                    <div class="text-3xl font-bold text-green-600">{{ report.low_count }}</div>
                    <div class="text-sm text-gray-600">Low</div>
                </div>
            </div>
            
            <div class="prose max-w-none">
                <p>{{ report.executive_summary }}</p>
            </div>
        </div>
    </div>
    
    <div class="space-y-6">
        {% for section in report.sections %}
        {{ component('card', title=section.title, content=section.content) }}
        {% endfor %}
    </div>
</div>
{% endblock %}'''
    
    def render_template(self, template_name: str, **context) -> str:
        """Render a template with context."""
        try:
            template = self.jinja_env.get_template(template_name)
            return template.render(**context)
        except Exception as e:
            return f"<div class='alert alert-error'>Template error: {str(e)}</div>"
    
    def set_theme(self, theme_name: str) -> bool:
        """Set the current theme."""
        return self.theme_manager.set_theme(theme_name)
    
    def get_available_themes(self) -> List[str]:
        """Get list of available themes."""
        return list(self.theme_manager.themes.keys())
    
    def generate_static_assets(self, output_dir: str = "static") -> None:
        """Generate static CSS and JS assets."""
        output_path = Path(output_dir)
        output_path.mkdir(exist_ok=True)
        
        # Generate CSS for all themes
        for theme_name in self.theme_manager.themes:
            css_content = self.theme_manager.generate_css_variables(theme_name)
            css_file = output_path / f"theme-{theme_name}.css"
            with open(css_file, 'w') as f:
                f.write(css_content)
        
        # Generate JavaScript utilities
        js_content = '''
        // VectorHunt AI Frontend Utilities
        
        class VectorHuntUI {
            constructor() {
                this.currentTheme = 'default';
                this.init();
            }
            
            init() {
                this.setupEventListeners();
                this.initializeComponents();
            }
            
            setupEventListeners() {
                // Theme switcher
                document.addEventListener('change', (e) => {
                    if (e.target.matches('[data-theme-switcher]')) {
                        this.switchTheme(e.target.value);
                    }
                });
                
                // Modal triggers
                document.addEventListener('click', (e) => {
                    if (e.target.matches('[data-modal-trigger]')) {
                        const modalId = e.target.getAttribute('data-modal-trigger');
                        this.showModal(modalId);
                    }
                    
                    if (e.target.matches('[data-modal-close]')) {
                        this.hideModal();
                    }
                });
            }
            
            switchTheme(themeName) {
                this.currentTheme = themeName;
                document.documentElement.setAttribute('data-theme', themeName);
                localStorage.setItem('vectorhunt-theme', themeName);
            }
            
            showModal(modalId) {
                const modal = document.getElementById(modalId);
                if (modal) {
                    modal.classList.remove('hidden');
                    document.body.classList.add('overflow-hidden');
                }
            }
            
            hideModal() {
                const modals = document.querySelectorAll('[data-modal]');
                modals.forEach(modal => {
                    modal.classList.add('hidden');
                });
                document.body.classList.remove('overflow-hidden');
            }
            
            initializeComponents() {
                // Initialize progress bars
                this.animateProgressBars();
                
                // Initialize tooltips
                this.initializeTooltips();
            }
            
            animateProgressBars() {
                const progressBars = document.querySelectorAll('[data-progress]');
                progressBars.forEach(bar => {
                    const value = bar.getAttribute('data-progress');
                    const fill = bar.querySelector('.progress-fill');
                    if (fill) {
                        setTimeout(() => {
                            fill.style.width = value + '%';
                        }, 100);
                    }
                });
            }
            
            initializeTooltips() {
                const tooltips = document.querySelectorAll('[data-tooltip]');
                tooltips.forEach(element => {
                    element.addEventListener('mouseenter', this.showTooltip);
                    element.addEventListener('mouseleave', this.hideTooltip);
                });
            }
            
            showTooltip(e) {
                const text = e.target.getAttribute('data-tooltip');
                const tooltip = document.createElement('div');
                tooltip.className = 'absolute z-50 px-2 py-1 text-sm text-white bg-gray-900 rounded shadow-lg';
                tooltip.textContent = text;
                tooltip.id = 'tooltip';
                
                document.body.appendChild(tooltip);
                
                const rect = e.target.getBoundingClientRect();
                tooltip.style.left = rect.left + (rect.width / 2) - (tooltip.offsetWidth / 2) + 'px';
                tooltip.style.top = rect.top - tooltip.offsetHeight - 5 + 'px';
            }
            
            hideTooltip() {
                const tooltip = document.getElementById('tooltip');
                if (tooltip) {
                    tooltip.remove();
                }
            }
        }
        
        // Initialize UI
        const vectorHuntUI = new VectorHuntUI();
        '''
        
        js_file = output_path / "vectorhunt.js"
        with open(js_file, 'w') as f:
            f.write(js_content)
    
    def create_custom_component(self, name: str, template: str) -> None:
        """Create a custom component template."""
        def component_func(**kwargs):
            return self.jinja_env.from_string(template).render(**kwargs)

        self.component_library.components[name] = component_func

    # Modern Visual Engine method delegations
    def create_banner(self) -> str:
        """Create an animated banner for VectorHunt AI"""
        return self.modern_engine.create_banner()

    def create_progress_bar(self, current: int, total: int, width: int = 50, tool: str = "") -> str:
        """Create a progress bar with tool information"""
        return self.modern_engine.create_progress_bar(current, total, width, tool)

    def render_progress_bar(self, progress: float, width: int = 40, style: str = 'cyber') -> str:
        """Render a progress bar with different styles"""
        return self.modern_engine.render_progress_bar(progress, width, style)

    def create_live_dashboard(self, processes: Dict[int, Dict[str, Any]]) -> str:
        """Create a live dashboard showing active processes"""
        return self.modern_engine.create_live_dashboard(processes)

    def format_vulnerability_card(self, vuln_data: Dict[str, Any]) -> str:
        """Format vulnerability data as a beautiful card"""
        return self.modern_engine.format_vulnerability_card(vuln_data)

    def format_error_card(self, error_type: str, tool_name: str, error_message: str, recovery_action: str = "") -> str:
        """Format error information as a card"""
        return self.modern_engine.format_error_card(error_type, tool_name, error_message, recovery_action)

    def format_tool_status(self, tool_name: str, status: str, target: str = "", progress: float = 0.0) -> str:
        """Format tool execution status"""
        return self.modern_engine.format_tool_status(tool_name, status, target, progress)

    def format_highlighted_text(self, text: str, highlight_type: str = "RED") -> str:
        """Format text with highlighting"""
        return self.modern_engine.format_highlighted_text(text, highlight_type)

    def format_vulnerability_severity(self, severity: str, count: int = 0) -> str:
        """Format severity with appropriate styling"""
        return self.modern_engine.format_vulnerability_severity(severity, count)

    def create_section_header(self, title: str, icon: str = "🔥", color: str = "FIRE_RED") -> str:
        """Create a section header with styling"""
        return self.modern_engine.create_section_header(title, icon, color)

    def format_command_execution(self, command: str, status: str, duration: float = 0.0) -> str:
        """Format command execution information"""
        return self.modern_engine.format_command_execution(command, status, duration)