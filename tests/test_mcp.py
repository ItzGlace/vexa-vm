import importlib.util
import json
import os
import subprocess
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch
spec = importlib.util.spec_from_file_location('vexa_mcp', Path(__file__).parents[1]/'docs/mcp/vexa_mcp.py')
mcp = importlib.util.module_from_spec(spec); spec.loader.exec_module(mcp)

# The Windows TLS provider needs SystemRoot. Keep the real provider in tests
# while isolating local VEXA_MCP_* credentials, grants and connection settings.
TEST_ENV = {'VEXA_MCP_API_KEY': 'local-test-key'}
if os.name == 'nt':
    TEST_ENV['SystemRoot'] = os.environ['SystemRoot']

class MCPTests(unittest.TestCase):
    def test_inventory_contract_matches_bridge_and_keeps_mutations_private(self):
        contract = Path(mcp.__file__).parents[1] / 'openapi.json'
        api = json.loads(contract.read_text(encoding='utf-8'))
        self.assertEqual(api['info']['x-product-version'], mcp.VERSION)
        paths = api['paths']
        self.assertEqual(paths['/api/v1/hardware/capabilities']['get']['x-any-of-scopes'],
                         ['host:read', 'vms:create'])
        for path in ('/api/v1/applications', '/api/v1/vms/{vm_id}/interfaces'):
            self.assertEqual(paths[path]['get']['x-required-scopes'], ['vms:read'])
        for path, verb in [
            ('/api/v1/vms/{vm_id}/applications', 'post'),
            ('/api/v1/vms/{vm_id}/backups', 'put'),
            ('/api/v1/provisioning/templates', 'post'),
            ('/api/v1/vms/{vm_id}/provisioning/retry', 'post'),
            ('/api/v1/alerts', 'put'),
        ]:
            operation = paths[path][verb]
            self.assertEqual(operation['security'], [{'adminSession': []}])
            self.assertIn({'$ref': '#/components/parameters/CsrfToken'}, operation['parameters'])
        schemas = api['components']['schemas']
        for option in ('hardware', 'interfaces', 'provisioning', 'application'):
            ref = schemas['VmCreate']['properties'][option]['$ref']
            self.assertFalse(schemas[ref.split('/')[-1]]['additionalProperties'])

    def test_transport_tls_and_route_boundaries(self):
        for value in ('http://example.com','https://u:p@example.com','https://example.com/x','https://example.com?key=x'):
            with self.assertRaises(ValueError): mcp.base_url(value)
        for path in ('//example.com','/api/v1/auth/login','/api/v1/vms/../admins','/api/v1/vms/%252e%252e','/api/v1/vms/x/password','/api/v1/vms/x/recovery','/api/v1/vms/x/console/keys'):
            with self.assertRaises(ValueError): mcp.safe_path(path)
        self.assertEqual(mcp.safe_path('/api/v1/vms?limit=10'),'/api/v1/vms?limit=10')
    def test_write_opt_in_is_separate_from_confirmation(self):
        with patch.dict(os.environ, TEST_ENV, clear=True):
            server=mcp.Server()
            with self.assertRaises(ValueError): server.write_access({'confirmed':True})
            os.environ['VEXA_MCP_ALLOW_WRITES']='1'
            with self.assertRaises(ValueError): server.write_access({'confirmed':False})
            server.write_access({'confirmed':True})
            with self.assertRaises(ValueError): server.call('admin_request',{'method':'GET','path':'/api/v1/vms','extra':True})
    def test_read_only_inventory_tools_use_fixed_scoped_routes(self):
        with patch.dict(os.environ, TEST_ENV, clear=True):
            server = mcp.Server()
            with patch.object(server, 'request', return_value={'items': []}) as request:
                for name, args, path in [
                    ('host_hardware', {}, '/api/v1/hardware/capabilities'),
                    ('vm_interfaces', {'vm_id': 'vm-123'}, '/api/v1/vms/vm-123/interfaces'),
                    ('application_catalog', {}, '/api/v1/applications'),
                ]:
                    self.assertFalse(server.call(name, args)['isError'])
                    request.assert_called_once_with('GET', path)
                    request.reset_mock()
                with self.assertRaises(ValueError):
                    server.call('vm_interfaces', {'vm_id': '../settings'})
                request.assert_not_called()

    def test_generic_api_cannot_issue_tokens_or_submit_setup_jobs(self):
        env = dict(TEST_ENV, VEXA_MCP_ALLOW_WRITES='1')
        with patch.dict(os.environ, env, clear=True):
            server = mcp.Server()
            with patch.object(server, 'request') as request:
                for path, body in [
                    ('provisioning/templates', {}),
                    ('vms/x/provisioning/retry', {}),
                    ('vms/x/applications', {'confirm': True}),
                    ('vms/x/status-tokens', {}),
                    ('vms/x/vnc-tokens', {}),
                    ('vms/x%3F/password', {}),
                    ('vms', {'metadata': {'private-key': 'hidden'}}),
                    ('vms', {'application': {'confirm': True}}),
                    ('vms', {'provisioning': {'script': 'hidden'}}),
                ]:
                    with self.subTest(path=path), self.assertRaises(mcp.OperationError):
                        server.call('admin_request', {
                            'method': 'POST', 'path': '/api/v1/' + path,
                            'body': body, 'confirmed': True,
                        })
                request.assert_not_called()
                request.return_value = {
                    'generated_password': 'hidden', 'items': [{'id': 'ok', 'secret': 'hidden'}]
                }
                result = server.call('admin_request', {
                    'method': 'POST', 'path': '/api/v1/vms', 'confirmed': True,
                    'body': {'hardware': {'cpu_model': 'host-model'}},
                })
                self.assertEqual(json.loads(result['content'][0]['text']), {'items': [{'id': 'ok'}]})
    def test_ppm_conversion_and_bounds(self):
        self.assertTrue(mcp.png_image(b'P6\n# comment\n1 1\n255\n\xff\x00\x00').startswith(b'\x89PNG'))
        for value in (b'P6\n9000 1\n255\nx',b'P6\n1 1\n255\nx',b'garbage'):
            with self.assertRaises(ValueError): mcp.png_image(value)
    def test_stdio_uses_authenticated_api_and_does_not_follow_redirects(self):
        seen=[]
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append((self.path,self.headers.get('Authorization')))
                if self.path.endswith('/redirect'):
                    self.send_response(302); self.send_header('Location','http://localhost:1/steal'); self.end_headers(); return
                self.send_response(200); self.send_header('Content-Type','application/json'); self.end_headers(); self.wfile.write(b'{"items":[]}')
            def log_message(self,*args): pass
        http=HTTPServer(('127.0.0.1',0),Handler)
        thread=threading.Thread(target=http.serve_forever,daemon=True); thread.start()
        try:
            environment=dict(os.environ,VEXA_MCP_URL=f'http://127.0.0.1:{http.server_port}',VEXA_MCP_API_KEY='local-test-key')
            requests=[{'jsonrpc':'2.0','id':1,'method':'initialize','params':{'protocolVersion':'2025-06-18'}}, {'jsonrpc':'2.0','method':'notifications/initialized'}, {'jsonrpc':'2.0','id':2,'method':'tools/list'}, {'jsonrpc':'2.0','id':3,'method':'tools/call','params':{'name':'admin_request','arguments':{'method':'GET','path':'/api/v1/vms'}}}, {'jsonrpc':'2.0','id':4,'method':'tools/call','params':{'name':'admin_request','arguments':{'method':'GET','path':'/api/v1/vms/redirect'}}}]
            run=subprocess.run([sys.executable,str(Path(mcp.__file__))],input='\n'.join(json.dumps(x) for x in requests)+'\n',capture_output=True,text=True,env=environment,check=True)
            results=[json.loads(x) for x in run.stdout.splitlines()]
            self.assertEqual(len(results),4)
            self.assertEqual(results[0]['result']['serverInfo']['version'], mcp.VERSION)
            tools = {item['name']: item for item in results[1]['result']['tools']}
            self.assertEqual(set(tools), {
                'admin_request', 'vm_screenshot', 'vm_console_keys', 'recover_password',
                'server_exec', 'serial_console', 'host_hardware', 'vm_interfaces', 'application_catalog',
            })
            for name in ('host_hardware', 'vm_interfaces', 'application_catalog'):
                self.assertTrue(tools[name]['annotations']['readOnlyHint'])
            self.assertFalse(results[2]['result']['isError'])
            self.assertTrue(results[3]['result']['isError'])
            self.assertEqual(seen,[('/api/v1/vms','Bearer local-test-key'),('/api/v1/vms/redirect','Bearer local-test-key')])
            self.assertNotIn('local-test-key',run.stdout+run.stderr)
        finally: http.shutdown(); http.server_close(); thread.join()
if __name__=='__main__': unittest.main()
