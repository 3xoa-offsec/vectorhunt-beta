"""
Enterprise API endpoints for VectorHunt AI.
Provides RBAC, compliance, workflow, and integration management.
"""

from flask import Blueprint, request, jsonify
from vectorhunt_ai.database import database_manager
from datetime import datetime

from ..utils.logging import get_logger
from ..enterprise.rbac import rbac_manager, Permission
from ..enterprise.audit import audit_logger, AuditEventType, AuditSeverity
from ..enterprise.compliance import compliance_manager, ComplianceFramework
from ..enterprise.workflow import workflow_engine
from ..enterprise.scope_manager import scope_manager
from ..enterprise.integrations import integration_manager
from ..enterprise.distributed import distributed_orchestrator

logger = get_logger("enterprise_api")

# Create Blueprint
enterprise_bp = Blueprint('enterprise', __name__, url_prefix='/api/enterprise')


# ============================================================================
# RBAC ENDPOINTS
# ============================================================================

@enterprise_bp.route('/auth/login', methods=['POST'])
def login():
    """User authentication"""
    try:
        data = request.get_json()
        username = data.get('username')
        password = data.get('password')
        
        if not username or not password:
            return jsonify({"error": "Username and password required"}), 400
        
        session_token = rbac_manager.authenticate_user(username, password)
        
        if session_token:
            # Log successful login
            user_info = None
            for user in rbac_manager.users.values():
                if user.username == username:
                    user_info = user
                    break
            
            audit_logger.log_event(
                AuditEventType.USER_LOGIN,
                AuditSeverity.MEDIUM,
                f"User login: {username}",
                "SUCCESS",
                user_id=user_info.id if user_info else None,
                source_ip=request.remote_addr,
                user_agent=request.headers.get('User-Agent')
            )
            
            return jsonify({
                "success": True,
                "session_token": session_token,
                "user_info": rbac_manager.get_user_info(user_info.id) if user_info else None,
                "timestamp": datetime.now().isoformat()
            })
        else:
            # Log failed login
            audit_logger.log_event(
                AuditEventType.USER_LOGIN,
                AuditSeverity.HIGH,
                f"Failed login attempt: {username}",
                "FAILED",
                source_ip=request.remote_addr,
                user_agent=request.headers.get('User-Agent')
            )
            
            return jsonify({"error": "Invalid credentials"}), 401
            
    except Exception as e:
        logger.error(f"Login error: {e}")
        return jsonify({"error": "Authentication failed"}), 500


@enterprise_bp.route('/auth/logout', methods=['POST'])
def logout():
    """User logout"""
    try:
        session_token = request.headers.get('Authorization', '').replace('Bearer ', '')
        
        if not session_token:
            return jsonify({"error": "Session token required"}), 400
        
        success = rbac_manager.logout_user(session_token)
        
        if success:
            return jsonify({
                "success": True,
                "message": "Logged out successfully"
            })
        else:
            return jsonify({"error": "Invalid session"}), 401
            
    except Exception as e:
        logger.error(f"Logout error: {e}")
        return jsonify({"error": "Logout failed"}), 500


@enterprise_bp.route('/users', methods=['GET'])
def list_users():
    """List all users"""
    try:
        session_token = request.headers.get('Authorization', '').replace('Bearer ', '')
        
        if not rbac_manager.check_permission(session_token, Permission.USER_READ):
            return jsonify({"error": "Insufficient permissions"}), 403
        
        users = rbac_manager.list_users()
        
        return jsonify({
            "success": True,
            "users": users,
            "total": len(users),
            "timestamp": datetime.now().isoformat()
        })
        
    except Exception as e:
        logger.error(f"List users error: {e}")
        return jsonify({"error": str(e)}), 500


@enterprise_bp.route('/users', methods=['POST'])
def create_user():
    """Create new user"""
    try:
        session_token = request.headers.get('Authorization', '').replace('Bearer ', '')
        
        if not rbac_manager.check_permission(session_token, Permission.USER_WRITE):
            return jsonify({"error": "Insufficient permissions"}), 403
        
        data = request.get_json()
        username = data.get('username')
        email = data.get('email')
        password = data.get('password')
        role_ids = data.get('roles', ['analyst'])
        
        if not all([username, email, password]):
            return jsonify({"error": "Username, email, and password required"}), 400
        
        user_id = rbac_manager.create_user(username, email, password, role_ids)
        
        # Log user creation
        audit_logger.log_event(
            AuditEventType.USER_CREATED,
            AuditSeverity.MEDIUM,
            f"User created: {username}",
            "SUCCESS",
            resource_type="user",
            resource_id=user_id,
            details={"username": username, "email": email, "roles": role_ids}
        )
        
        return jsonify({
            "success": True,
            "user_id": user_id,
            "message": f"User {username} created successfully"
        })
        
    except Exception as e:
        logger.error(f"Create user error: {e}")
        return jsonify({"error": str(e)}), 500


@enterprise_bp.route('/roles', methods=['GET'])
def list_roles():
    """List all roles"""
    try:
        session_token = request.headers.get('Authorization', '').replace('Bearer ', '')
        
        if not rbac_manager.check_permission(session_token, Permission.USER_READ):
            return jsonify({"error": "Insufficient permissions"}), 403
        
        roles = rbac_manager.list_roles()
        
        return jsonify({
            "success": True,
            "roles": roles,
            "total": len(roles),
            "timestamp": datetime.now().isoformat()
        })
        
    except Exception as e:
        logger.error(f"List roles error: {e}")
        return jsonify({"error": str(e)}), 500


# ============================================================================
# COMPLIANCE ENDPOINTS
# ============================================================================

@enterprise_bp.route('/compliance/frameworks', methods=['GET'])
def list_compliance_frameworks():
    """List supported compliance frameworks"""
    try:
        session_token = request.headers.get('Authorization', '').replace('Bearer ', '')
        
        if not rbac_manager.check_permission(session_token, Permission.SYSTEM_AUDIT):
            return jsonify({"error": "Insufficient permissions"}), 403
        
        frameworks = [
            {
                "id": framework.value,
                "name": framework.name,
                "description": f"{framework.value.upper()} compliance framework"
            }
            for framework in ComplianceFramework
        ]
        
        return jsonify({
            "success": True,
            "frameworks": frameworks,
            "total": len(frameworks),
            "timestamp": datetime.now().isoformat()
        })
        
    except Exception as e:
        logger.error(f"List frameworks error: {e}")
        return jsonify({"error": str(e)}), 500


@enterprise_bp.route('/compliance/report/<framework>', methods=['POST'])
def generate_compliance_report(framework):
    """Generate compliance report for specific framework"""
    try:
        session_token = request.headers.get('Authorization', '').replace('Bearer ', '')
        
        if not rbac_manager.check_permission(session_token, Permission.REPORT_READ):
            return jsonify({"error": "Insufficient permissions"}), 403
        
        # Validate framework
        try:
            compliance_framework = ComplianceFramework(framework)
        except ValueError:
            return jsonify({"error": f"Invalid framework: {framework}"}), 400
        
        # Get vulnerabilities for report
        data = request.get_json() or {}
        target = data.get('target')
        
        if target:
            vulnerabilities = database_manager.get_vulnerabilities_by_target(target)
        else:
            # Get all vulnerabilities
            vulnerabilities = database_manager.get_vulnerabilities_by_target(None)
        
        # Generate compliance report
        report = compliance_manager.generate_compliance_report(compliance_framework, vulnerabilities)
        
        return jsonify({
            "success": True,
            "framework": framework,
            "report": report,
            "timestamp": datetime.now().isoformat()
        })
        
    except Exception as e:
        logger.error(f"Compliance report error: {e}")
        return jsonify({"error": str(e)}), 500


@enterprise_bp.route('/compliance/dashboard', methods=['GET'])
def compliance_dashboard():
    """Get compliance dashboard for all frameworks"""
    try:
        session_token = request.headers.get('Authorization', '').replace('Bearer ', '')
        
        if not rbac_manager.check_permission(session_token, Permission.SYSTEM_AUDIT):
            return jsonify({"error": "Insufficient permissions"}), 403
        
        # Get all vulnerabilities
        vulnerabilities = database_manager.get_vulnerabilities_by_target(None)
        
        # Generate dashboard
        dashboard = compliance_manager.get_compliance_dashboard(vulnerabilities)
        
        return jsonify({
            "success": True,
            "dashboard": dashboard,
            "timestamp": datetime.now().isoformat()
        })
        
    except Exception as e:
        logger.error(f"Compliance dashboard error: {e}")
        return jsonify({"error": str(e)}), 500


# ============================================================================
# WORKFLOW ENDPOINTS
# ============================================================================

@enterprise_bp.route('/workflows/templates', methods=['GET'])
def list_workflow_templates():
    """List available workflow templates"""
    try:
        session_token = request.headers.get('Authorization', '').replace('Bearer ', '')
        
        if not rbac_manager.check_permission(session_token, Permission.SCAN_READ):
            return jsonify({"error": "Insufficient permissions"}), 403
        
        templates = workflow_engine.get_workflow_templates()
        
        return jsonify({
            "success": True,
            "templates": templates,
            "total": len(templates),
            "timestamp": datetime.now().isoformat()
        })
        
    except Exception as e:
        logger.error(f"List templates error: {e}")
        return jsonify({"error": str(e)}), 500


@enterprise_bp.route('/workflows', methods=['POST'])
def create_workflow():
    """Create workflow from template"""
    try:
        session_token = request.headers.get('Authorization', '').replace('Bearer ', '')
        
        if not rbac_manager.check_permission(session_token, Permission.SCAN_WRITE):
            return jsonify({"error": "Insufficient permissions"}), 403
        
        data = request.get_json()
        template_name = data.get('template_name')
        target = data.get('target')
        custom_params = data.get('custom_params', {})
        
        if not template_name or not target:
            return jsonify({"error": "Template name and target required"}), 400
        
        # Get user ID from session
        session = rbac_manager.validate_session(session_token)
        user_id = session.get('user_id') if session else 'unknown'
        
        # Check scope authorization
        scope_check = scope_manager.check_target_authorized(target, user_id)
        if not scope_check["authorized"]:
            return jsonify({
                "error": "Target not authorized for scanning",
                "reason": scope_check["reason"]
            }), 403
        
        workflow_id = workflow_engine.create_workflow_from_template(
            template_name, target, user_id, custom_params
        )
        
        return jsonify({
            "success": True,
            "workflow_id": workflow_id,
            "message": "Workflow created successfully",
            "timestamp": datetime.now().isoformat()
        })
        
    except Exception as e:
        logger.error(f"Create workflow error: {e}")
        return jsonify({"error": str(e)}), 500


@enterprise_bp.route('/workflows', methods=['GET'])
def list_workflows():
    """List workflows"""
    try:
        session_token = request.headers.get('Authorization', '').replace('Bearer ', '')
        
        if not rbac_manager.check_permission(session_token, Permission.SCAN_READ):
            return jsonify({"error": "Insufficient permissions"}), 403
        
        # Get user ID for filtering
        session = rbac_manager.validate_session(session_token)
        user_id = session.get('user_id') if session else None
        
        # Filter workflows based on permissions
        if rbac_manager.check_permission(session_token, Permission.SYSTEM_ADMIN):
            # Admin can see all workflows
            workflows = workflow_engine.list_workflows()
        else:
            # Regular users see only their workflows
            workflows = workflow_engine.list_workflows(created_by=user_id)
        
        return jsonify({
            "success": True,
            "workflows": workflows,
            "total": len(workflows),
            "timestamp": datetime.now().isoformat()
        })
        
    except Exception as e:
        logger.error(f"List workflows error: {e}")
        return jsonify({"error": str(e)}), 500


@enterprise_bp.route('/workflows/<workflow_id>/approve', methods=['POST'])
def approve_workflow(workflow_id):
    """Approve workflow execution"""
    try:
        session_token = request.headers.get('Authorization', '').replace('Bearer ', '')
        
        if not rbac_manager.check_permission(session_token, Permission.SCAN_EXECUTE):
            return jsonify({"error": "Insufficient permissions"}), 403
        
        data = request.get_json() or {}
        approval_id = data.get('approval_id')
        
        if not approval_id:
            return jsonify({"error": "Approval ID required"}), 400
        
        session = rbac_manager.validate_session(session_token)
        user_id = session.get('user_id') if session else 'unknown'
        
        success = workflow_engine.approve_workflow(approval_id, user_id, session_token)
        
        if success:
            return jsonify({
                "success": True,
                "message": "Workflow approved successfully",
                "timestamp": datetime.now().isoformat()
            })
        else:
            return jsonify({"error": "Approval failed"}), 400
            
    except Exception as e:
        logger.error(f"Workflow approval error: {e}")
        return jsonify({"error": str(e)}), 500


@enterprise_bp.route('/workflows/approvals/pending', methods=['GET'])
def get_pending_approvals():
    """Get pending approval requests"""
    try:
        session_token = request.headers.get('Authorization', '').replace('Bearer ', '')
        
        if not rbac_manager.check_permission(session_token, Permission.SCAN_EXECUTE):
            return jsonify({"error": "Insufficient permissions"}), 403
        
        approvals = workflow_engine.get_pending_approvals()
        
        return jsonify({
            "success": True,
            "pending_approvals": approvals,
            "total": len(approvals),
            "timestamp": datetime.now().isoformat()
        })
        
    except Exception as e:
        logger.error(f"Get pending approvals error: {e}")
        return jsonify({"error": str(e)}), 500


# ============================================================================
# SCOPE MANAGEMENT ENDPOINTS
# ============================================================================

@enterprise_bp.route('/scope/rules', methods=['GET'])
def list_scope_rules():
    """List scope rules"""
    try:
        session_token = request.headers.get('Authorization', '').replace('Bearer ', '')
        
        if not rbac_manager.check_permission(session_token, Permission.SYSTEM_CONFIG):
            return jsonify({"error": "Insufficient permissions"}), 403
        
        rule_type = request.args.get('type')
        rules = scope_manager.get_scope_rules(rule_type)
        
        return jsonify({
            "success": True,
            "rules": rules,
            "total": len(rules),
            "timestamp": datetime.now().isoformat()
        })
        
    except Exception as e:
        logger.error(f"List scope rules error: {e}")
        return jsonify({"error": str(e)}), 500


@enterprise_bp.route('/scope/rules', methods=['POST'])
def create_scope_rule():
    """Create new scope rule"""
    try:
        session_token = request.headers.get('Authorization', '').replace('Bearer ', '')
        
        if not rbac_manager.check_permission(session_token, Permission.SYSTEM_CONFIG):
            return jsonify({"error": "Insufficient permissions"}), 403
        
        data = request.get_json()
        name = data.get('name')
        rule_type = data.get('rule_type')
        target_type = data.get('target_type')
        pattern = data.get('pattern')
        description = data.get('description', '')
        
        if not all([name, rule_type, target_type, pattern]):
            return jsonify({"error": "Name, rule_type, target_type, and pattern required"}), 400
        
        session = rbac_manager.validate_session(session_token)
        user_id = session.get('user_id') if session else 'unknown'
        
        rule_id = scope_manager.add_scope_rule(
            name, rule_type, target_type, pattern, description, user_id
        )
        
        return jsonify({
            "success": True,
            "rule_id": rule_id,
            "message": "Scope rule created successfully",
            "timestamp": datetime.now().isoformat()
        })
        
    except Exception as e:
        logger.error(f"Create scope rule error: {e}")
        return jsonify({"error": str(e)}), 500


@enterprise_bp.route('/scope/check', methods=['POST'])
def check_scope_authorization():
    """Check if targets are authorized"""
    try:
        session_token = request.headers.get('Authorization', '').replace('Bearer ', '')
        
        if not rbac_manager.check_permission(session_token, Permission.SCAN_READ):
            return jsonify({"error": "Insufficient permissions"}), 403
        
        data = request.get_json()
        targets = data.get('targets', [])
        
        if not targets:
            return jsonify({"error": "Targets list required"}), 400
        
        session = rbac_manager.validate_session(session_token)
        user_id = session.get('user_id') if session else None
        
        # Check authorization for all targets
        results = scope_manager.bulk_authorize_targets(targets, user_id)
        
        return jsonify({
            "success": True,
            "authorization_results": results,
            "timestamp": datetime.now().isoformat()
        })
        
    except Exception as e:
        logger.error(f"Scope check error: {e}")
        return jsonify({"error": str(e)}), 500


@enterprise_bp.route('/scope/violations', methods=['GET'])
def get_scope_violations():
    """Get scope violations"""
    try:
        session_token = request.headers.get('Authorization', '').replace('Bearer ', '')
        
        if not rbac_manager.check_permission(session_token, Permission.SYSTEM_AUDIT):
            return jsonify({"error": "Insufficient permissions"}), 403
        
        limit = int(request.args.get('limit', 100))
        violations = scope_manager.get_violations(limit)
        
        return jsonify({
            "success": True,
            "violations": violations,
            "total": len(violations),
            "timestamp": datetime.now().isoformat()
        })
        
    except Exception as e:
        logger.error(f"Get violations error: {e}")
        return jsonify({"error": str(e)}), 500


# ============================================================================
# INTEGRATION ENDPOINTS
# ============================================================================

@enterprise_bp.route('/integrations/status', methods=['GET'])
def get_integration_status():
    """Get status of all integrations"""
    try:
        session_token = request.headers.get('Authorization', '').replace('Bearer ', '')
        
        if not rbac_manager.check_permission(session_token, Permission.SYSTEM_AUDIT):
            return jsonify({"error": "Insufficient permissions"}), 403
        
        status = integration_manager.get_integration_status()
        
        return jsonify({
            "success": True,
            "integration_status": status,
            "timestamp": datetime.now().isoformat()
        })
        
    except Exception as e:
        logger.error(f"Integration status error: {e}")
        return jsonify({"error": str(e)}), 500


# ============================================================================
# DISTRIBUTED COMPUTING ENDPOINTS
# ============================================================================

@enterprise_bp.route('/distributed/status', methods=['GET'])
def get_distributed_status():
    """Get distributed computing cluster status"""
    try:
        session_token = request.headers.get('Authorization', '').replace('Bearer ', '')
        
        if not rbac_manager.check_permission(session_token, Permission.SYSTEM_AUDIT):
            return jsonify({"error": "Insufficient permissions"}), 403
        
        status = distributed_orchestrator.get_cluster_status()
        
        return jsonify({
            "success": True,
            "cluster_status": status,
            "timestamp": datetime.now().isoformat()
        })
        
    except Exception as e:
        logger.error(f"Distributed status error: {e}")
        return jsonify({"error": str(e)}), 500


@enterprise_bp.route('/distributed/scan', methods=['POST'])
def submit_distributed_scan():
    """Submit distributed scan across multiple targets"""
    try:
        session_token = request.headers.get('Authorization', '').replace('Bearer ', '')
        
        if not rbac_manager.check_permission(session_token, Permission.SCAN_EXECUTE):
            return jsonify({"error": "Insufficient permissions"}), 403
        
        data = request.get_json()
        targets = data.get('targets', [])
        tool_name = data.get('tool_name')
        parameters = data.get('parameters', {})
        
        if not targets or not tool_name:
            return jsonify({"error": "Targets and tool_name required"}), 400
        
        # Check scope authorization for all targets
        session = rbac_manager.validate_session(session_token)
        user_id = session.get('user_id') if session else None
        
        auth_results = scope_manager.bulk_authorize_targets(targets, user_id)
        
        if not auth_results["authorized_targets"]:
            return jsonify({
                "error": "No authorized targets",
                "authorization_results": auth_results
            }), 403
        
        # Submit distributed scan
        # Create async task for distributed scan
        import asyncio
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            task_ids = loop.run_until_complete(
                distributed_orchestrator.execute_distributed_scan(
                    auth_results["authorized_targets"], tool_name, parameters
                )
            )
        finally:
            loop.close()
        
        return jsonify({
            "success": True,
            "task_ids": task_ids,
            "authorized_targets": len(auth_results["authorized_targets"]),
            "unauthorized_targets": len(auth_results["unauthorized_targets"]),
            "timestamp": datetime.now().isoformat()
        })
        
    except Exception as e:
        logger.error(f"Distributed scan error: {e}")
        return jsonify({"error": str(e)}), 500


# ============================================================================
# AUDIT ENDPOINTS
# ============================================================================

@enterprise_bp.route('/audit/events', methods=['GET'])
def get_audit_events():
    """Get audit events"""
    try:
        session_token = request.headers.get('Authorization', '').replace('Bearer ', '')
        
        if not rbac_manager.check_permission(session_token, Permission.SYSTEM_AUDIT):
            return jsonify({"error": "Insufficient permissions"}), 403
        
        # Parse query parameters
        event_type = request.args.get('event_type')
        user_id = request.args.get('user_id')
        start_time = request.args.get('start_time')
        end_time = request.args.get('end_time')
        limit = int(request.args.get('limit', 100))
        
        # Convert event_type string to enum if provided
        event_type_enum = None
        if event_type:
            try:
                event_type_enum = AuditEventType(event_type)
            except ValueError:
                return jsonify({"error": f"Invalid event_type: {event_type}"}), 400
        
        events = audit_logger.get_events(
            event_type=event_type_enum,
            user_id=user_id,
            start_time=start_time,
            end_time=end_time,
            limit=limit
        )
        
        return jsonify({
            "success": True,
            "events": events,
            "total": len(events),
            "timestamp": datetime.now().isoformat()
        })
        
    except Exception as e:
        logger.error(f"Get audit events error: {e}")
        return jsonify({"error": str(e)}), 500


@enterprise_bp.route('/audit/statistics', methods=['GET'])
def get_audit_statistics():
    """Get audit statistics"""
    try:
        session_token = request.headers.get('Authorization', '').replace('Bearer ', '')
        
        if not rbac_manager.check_permission(session_token, Permission.SYSTEM_AUDIT):
            return jsonify({"error": "Insufficient permissions"}), 403
        
        stats = audit_logger.get_audit_statistics()
        
        return jsonify({
            "success": True,
            "statistics": stats,
            "timestamp": datetime.now().isoformat()
        })
        
    except Exception as e:
        logger.error(f"Audit statistics error: {e}")
        return jsonify({"error": str(e)}), 500


@enterprise_bp.route('/audit/verify', methods=['POST'])
def verify_audit_chain():
    """Verify audit chain integrity"""
    try:
        session_token = request.headers.get('Authorization', '').replace('Bearer ', '')
        
        if not rbac_manager.check_permission(session_token, Permission.SYSTEM_AUDIT):
            return jsonify({"error": "Insufficient permissions"}), 403
        
        verification_result = audit_logger.verify_audit_chain()
        
        return jsonify({
            "success": True,
            "verification": verification_result,
            "timestamp": datetime.now().isoformat()
        })
        
    except Exception as e:
        logger.error(f"Audit verification error: {e}")
        return jsonify({"error": str(e)}), 500


# ============================================================================
# AI PROVIDER ENDPOINTS
# ============================================================================

@enterprise_bp.route('/ai/providers', methods=['GET'])
async def list_ai_providers():
    """List available AI providers"""
    try:
        from ..mcp.adapters import adapter_manager
        
        providers = adapter_manager.get_available_providers()
        capabilities = await adapter_manager.get_all_capabilities()
        
        return jsonify({
            "success": True,
            "providers": providers,
            "capabilities": capabilities,
            "timestamp": datetime.now().isoformat()
        })
        
    except Exception as e:
        logger.error(f"List AI providers error: {e}")
        return jsonify({"error": str(e)}), 500


@enterprise_bp.route('/ai/analyze', methods=['POST'])
async def ai_security_analysis():
    """AI-powered security analysis"""
    try:
        from ..mcp.adapters import adapter_manager
        from ..dispatcher import execute_tool_from_json

        session_token = request.headers.get('Authorization', '').replace('Bearer ', '')
        
        if not rbac_manager.check_permission(session_token, Permission.SCAN_READ):
            return jsonify({"error": "Insufficient permissions"}), 403
        
        data = request.get_json()
        target = data.get('target')
        prompt = data.get('prompt') # Allow a user-provided prompt
        provider = data.get('provider', 'local_llama') # Default to local_llama for testing
        
        if not target and not prompt:
            return jsonify({"error": "Target or prompt required"}), 400
        
        logger.info(f"Received AI analysis request. Provider: {provider}, Target: {target or 'None'}, Prompt: {prompt or 'Default'}")

        # Check scope authorization if a target is provided
        if target:
            session = rbac_manager.validate_session(session_token)
            user_id = session.get('user_id') if session else None

            scope_check = scope_manager.check_target_authorized(target, user_id)
            if not scope_check["authorized"]:
                return jsonify({
                    "error": "Target not authorized",
                    "reason": scope_check["reason"]
                }), 403
        
        # Construct a default prompt if one isn't provided
        if not prompt:
            prompt = f"You are a security testing assistant. Your goal is to choose the best tool to scan the target: {target}. Your available tools are nmap_scan, nuclei_scan, and gobuster_scan. Respond with a JSON object specifying the 'tool_name' and 'parameters' for the tool you choose. For example: {{\"tool_name\": \"nmap_scan\", \"parameters\": {{\"target\": \"{target}\"}}}}"

        # Initialize adapters if they haven't been already
        if not adapter_manager.adapters.get(provider) or not adapter_manager.adapters[provider].session:
             await adapter_manager.initialize_all()

        # Send the prompt to the selected AI provider
        ai_response = await adapter_manager.send_to_provider(provider, prompt)

        if not ai_response.get("success"):
            return jsonify({"success": False, "error": f"AI provider error: {ai_response.get('error')}"}), 500

        # Check for a structured response (from our modified LocalLlamaAdapter)
        if "structured_response" in ai_response:
            tool_call_data = ai_response["structured_response"]
            logger.info(f"Received structured tool call from AI: {tool_call_data}")

            # Execute the tool using the dispatcher
            execution_result = await execute_tool_from_json(tool_call_data)
            logger.info(f"Returning tool execution result to client.")
            return jsonify(execution_result)
        
        # Fallback for models that don't provide a structured response
        elif "function_call" in ai_response:
            # This block demonstrates how to handle a function call from Gemini
            # and would be used in a multi-turn agentic loop.
            tool_call = ai_response["function_call"]
            logger.info(f"Received function call from AI: {tool_call}")

            # The dispatcher would need to be adapted to handle this format if different
            # execution_result = await execute_tool_from_json(tool_call)

            # To continue the conversation, you would send the result back:
            # conversation_history.append({"role": "model", "parts": [{"functionCall": tool_call}]})
            # conversation_history.append({"role": "function", "parts": [{"functionResponse": ...}]})
            # And then call send_to_provider again with the updated history.

            return jsonify({
                "success": True,
                "ai_response": ai_response,
                "message": "Received a function call from the AI. Multi-turn execution is required to complete."
            })
        else:
            logger.info(f"Received plain text response from AI: {ai_response.get('response')}")
            return jsonify({
                "success": True,
                "ai_response": ai_response.get('response'),
                "message": "AI returned a text response. The new JSON dispatcher requires a structured JSON tool call."
            })

    except Exception as e:
        logger.error(f"AI analysis error: {e}")
        return jsonify({"error": str(e)}), 500