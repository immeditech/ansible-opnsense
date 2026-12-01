from ansible.module_utils.basic import AnsibleModule

from ansible_collections.oxlorg.opnsense.plugins.module_utils.base.api import \
    Session
from ansible_collections.oxlorg.opnsense.plugins.module_utils.base.module import GeneralModule


class General(GeneralModule):
    CMDS = {
        'set': 'set',
        'search': 'get',
    }
    API_KEY_PATH = 'hasync'
    API_MOD = 'core'
    API_CONT = 'hasync'
    FIELDS_CHANGE = [
        'preempt', 'disconnect_ppps', 'pfsync_interface', 'pfsync_peer_ip', 'pfsync_version', 'synchronize_to_ip',
        'verify_peer', 'username', 'syncitems',
    ]
    FIELDS_ALL = ['password']
    FIELDS_ALL.extend(FIELDS_CHANGE)
    FIELDS_TRANSLATE = {
        'preempt': 'disablepreempt',
        'disconnect_ppps': 'disconnectppps',
        'pfsync_interface': 'pfsyncinterface',
        'pfsync_peer_ip': 'pfsyncpeerip',
        'pfsync_version': 'pfsyncversion',
        'synchronize_to_ip': 'synchronizetoip',
        'verify_peer': 'verifypeer',
    }
    FIELDS_BOOL_INVERT = ['preempt']
    FIELDS_TYPING = {
        'bool': ['preempt', 'disconnect_ppps', 'verify_peer'],
        'select': ['pfsync_interface', 'pfsync_version'],
        'list': ['syncitems'],
    }
    FIELDS_DIFF_NO_LOG = ['password']

    def __init__(self, module: AnsibleModule, result: dict, session: Session = None):
        GeneralModule.__init__(self=self, m=module, r=result, s=session)

    def check(self) -> None:
        if self.p['update_password'] == 'always':
            self.FIELDS_CHANGE = self.FIELDS_CHANGE + ['password']

        self._base_check()

    def build_request(self) -> dict:
        # The generic builder sends every field of FIELDS_ALL. Without a
        # password supplied that is `password: ''`, and since OPNsense stores
        # it as a plain TextField the empty value wipes the saved sync
        # password - the XMLRPC sync then fails with "Authentication failed".
        # A field missing from the request is left untouched by the API, so
        # only send it when the caller really wants to write one.
        if self.p['update_password'] == 'always' and self.p['password']:
            return self._base_build_request()

        return self._base_build_request(ignore_fields=['password'])
