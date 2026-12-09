"""
A member's new device joins their groups by itself (MLS external commit):
public GroupInfo storage (members only, current epoch only) and the external-join commit
(only a NEW device of a member who is already active; never a new person; epoch-checked).
"""
import base64
import os
import secrets
import sys
import unittest

os.environ["TESTING"] = "1"
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from eth_account import Account

import e2ee_db
import e2ee_routes
import platform_db
from test_paid_membership_and_groups import TestPaidMembershipAndGroups as _Base
from test_chat_features import TestChatFeatures as _Feat
from test_e2ee_security import generate_signed_test_device


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


class _Fixtures(unittest.TestCase):
    __test__ = False


for _name in ("setUpClass", "tearDownClass", "setUp", "_enable_paywall", "_tx_result", "_siwe_login",
              "_make_admin", "_create_group"):
    setattr(_Fixtures, _name, _Base.__dict__[_name])
for _name in ("_member", "_group", "_gsend"):
    setattr(_Fixtures, _name, _Feat.__dict__[_name])
del _Base, _Feat


class TestGroupDeviceJoin(_Fixtures):
    __test__ = True

    def setUp(self):
        super().setUp()
        e2ee_routes._rate_buckets.clear()
        platform_db.auth_cache.invalidate_all()

    def _new_device(self, m):
        dev = f"dev_n_{secrets.token_hex(5)}"
        bundle, _ = generate_signed_test_device(m["uid"], dev)
        self.assertEqual(self.client.post("/api/e2ee/devices/register", json=bundle, headers=m["h"]).status_code, 200)
        return dev

    def _epoch(self, gid):
        return e2ee_db.get_mls_group(gid)["current_epoch"]

    def _join(self, gid, m, dev, epoch=None):
        return self.client.post(f"/api/e2ee/groups/{gid}/external-join", headers=m["h"], json={
            "device_id": dev, "expected_epoch": self._epoch(gid) if epoch is None else epoch,
            "mls_commit_b64": _b64(secrets.token_bytes(200))})

    def test_group_info_members_only_current_epoch_only(self):
        admin, m, outsider = self._member(), self._member(), self._member()
        gid = self._group(admin, m)
        ep = self._epoch(gid)
        body = {"device_id": m["dev"], "epoch": ep, "group_info_b64": _b64(secrets.token_bytes(300))}
        self.assertEqual(self.client.get(f"/api/e2ee/groups/{gid}/group-info", headers=m["h"]).status_code, 404)
        r = self.client.put(f"/api/e2ee/groups/{gid}/group-info", headers=m["h"], json=body)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertTrue(r.json()["stored"])
        got = self.client.get(f"/api/e2ee/groups/{gid}/group-info", headers=admin["h"]).json()
        self.assertEqual((got["epoch"], got["group_info_b64"]), (ep, body["group_info_b64"]))
        # same epoch again / an old epoch: not stored
        self.assertFalse(self.client.put(f"/api/e2ee/groups/{gid}/group-info", headers=admin["h"], json={**body, "device_id": admin["dev"]}).json()["stored"])
        self.assertFalse(self.client.put(f"/api/e2ee/groups/{gid}/group-info", headers=m["h"], json={**body, "epoch": ep - 1}).json()["stored"])
        # outsiders: neither read nor write
        self.assertEqual(self.client.get(f"/api/e2ee/groups/{gid}/group-info", headers=outsider["h"]).status_code, 403)
        self.assertEqual(self.client.put(f"/api/e2ee/groups/{gid}/group-info", headers=outsider["h"], json={**body, "device_id": outsider["dev"]}).status_code, 403)
        # a member cannot publish with a device that is not in the group
        other_dev = self._new_device(m)
        self.assertEqual(self.client.put(f"/api/e2ee/groups/{gid}/group-info", headers=m["h"], json={**body, "device_id": other_dev}).status_code, 403)
        # the groups list says which epoch the stored GroupInfo is at
        mine = {g["group_id"]: g for g in self.client.get("/api/e2ee/groups", headers=m["h"]).json()["groups"]}
        self.assertEqual(mine[gid]["group_info_epoch"], ep)

    def test_new_device_of_member_joins_and_can_send(self):
        admin, m = self._member(), self._member()
        gid = self._group(admin, m)
        ep = self._epoch(gid)
        new_dev = self._new_device(m)
        r = self._join(gid, m, new_dev)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["epoch"], ep + 1)
        self.assertEqual(self._epoch(gid), ep + 1)
        self.assertTrue(e2ee_db.is_active_group_member(gid, m["uid"], new_dev))
        # other members see the external commit in the commit feed
        commits = self.client.get(f"/api/e2ee/groups/{gid}/commits?after_epoch={ep}", headers=admin["h"])
        self.assertEqual(commits.status_code, 200, commits.text)
        self.assertIn("external_join", [c["commit_type"] for c in commits.json()["commits"]])
        # the new device can now send in the group
        r = self.client.post(f"/api/e2ee/groups/{gid}/messages", headers=m["h"], json={
            "message_id": "msg_" + secrets.token_hex(8), "epoch": ep + 1, "sender_device_id": new_dev,
            "mls_ciphertext_b64": _b64(secrets.token_bytes(40))})
        self.assertEqual(r.status_code, 200, r.text)

    def test_external_join_refuses_outsiders_foreign_devices_and_stale_epochs(self):
        admin, m, outsider = self._member(), self._member(), self._member()
        gid = self._group(admin, m)
        ep = self._epoch(gid)
        # a person who is not in the group cannot get in this way
        self.assertEqual(self._join(gid, outsider, self._new_device(outsider)).status_code, 403)
        # someone else's device cannot be used
        self.assertEqual(self._join(gid, m, admin["dev"]).status_code, 403)
        # stale epoch -> 409, nothing changed
        new_dev = self._new_device(m)
        r = self._join(gid, m, new_dev, epoch=ep - 1)
        self.assertEqual(r.status_code, 409)
        self.assertEqual(r.json()["detail"]["current_epoch"], ep)
        self.assertEqual(self._epoch(gid), ep)
        self.assertFalse(e2ee_db.is_active_group_member(gid, m["uid"], new_dev))
        # unknown group
        self.assertIn(self._join("grp_" + "0" * 24, m, new_dev, epoch=0).status_code, (403, 404))

    def _remove_commit(self, gid, committer, removed):
        return self.client.post(f"/api/e2ee/groups/{gid}/commits", headers=committer["h"], json={
            "committer_device_id": committer["dev"], "expected_epoch": self._epoch(gid), "commit_type": "remove",
            "mls_commit_b64": _b64(secrets.token_bytes(120)), "removed_members": removed})

    def test_any_member_device_may_remove_a_revoked_device_but_nothing_else(self):
        admin, m, other = self._member(), self._member(), self._member()
        gid = self._group(admin, m)
        new_dev = self._new_device(m)
        self.assertEqual(self._join(gid, m, new_dev).status_code, 200)
        # a plain member may not remove someone else's ACTIVE device (admin-only, as before)
        self.assertEqual(self._remove_commit(gid, m, [{"user_id": admin["uid"], "device_id": admin["dev"]}]).status_code, 403)
        # m revokes the new device (lost phone): any member device may now take it out of the group
        self.assertEqual(self.client.post(f"/api/e2ee/devices/{new_dev}/revoke", headers=m["h"]).status_code, 200)
        self.assertEqual(self._remove_commit(gid, m, [{"user_id": admin["uid"], "device_id": new_dev}]).status_code, 403)  # wrong owner
        self.assertEqual(self._remove_commit(gid, m, [{"user_id": m["uid"]}]).status_code, 403)  # whole member: admin-only
        r = self._remove_commit(gid, m, [{"user_id": m["uid"], "device_id": new_dev}])
        self.assertEqual(r.status_code, 200, r.text)
        # m (and its first device) stays in the group
        self.assertTrue(e2ee_db.is_active_group_member(gid, m["uid"], m["dev"]))
        self.assertFalse(e2ee_db.is_active_group_member(gid, m["uid"], new_dev))


if __name__ == "__main__":
    unittest.main()