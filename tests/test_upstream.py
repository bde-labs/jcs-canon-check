import hashlib
import unittest
from pathlib import Path
from jcs_canon_check.canon import canonicalize

ROOT = Path(__file__).resolve().parent
FILES = {'upstream/inhex/arrays.txt': 'b0dbf10941ea44ba8c8f4ef45c56c32771576fbf14f3db82e45dfd21e2fbf79e', 'upstream/inhex/french.txt': 'f4c0ff668ef1314274bedfeea4fe25cf9bc82bff95af958d27af90ade744c97a', 'upstream/inhex/structures.txt': '34ba34a6e376887df7920eca878c5cb506f1c465f8868d24c786f6410d551ca3', 'upstream/inhex/unicode.txt': 'bccc38fb533fd0211c0c1be004f6f5fbd43b8783625257dcbc17680990851987', 'upstream/inhex/values.txt': '861f76e64d8279d632ec4e3d83d43350217c6a208714c8c514cc23bcfb8d5348', 'upstream/inhex/weird.txt': 'd1592c9fa85edca6e52365d147763e6a4e92ff201ebb5d2d4a5927b365a9645e', 'upstream/outhex/arrays.txt': 'e306733ca0c4da9595ebde73ec072c295f0f9ef0ea4aafc4d267d4a04988ce51', 'upstream/outhex/french.txt': 'f9b3bfd02f4edb3d0a490703153d836db5ef0a2090a9d3357f8c3797e12d4043', 'upstream/outhex/structures.txt': '063ee2bc6fa3f93b2a131841315f5c6bf0ea7488cc128ed50725cabf5592627b', 'upstream/outhex/unicode.txt': '0471fea1ee0464e435a52510d2c187b216961a5e7e2665402ea9cb1cd04109ca', 'upstream/outhex/values.txt': 'b8b802e82c7bead71a7841e27fce6458854eb72ffd0eaa51474dacdfbdf3ab64', 'upstream/outhex/weird.txt': '1061953c7129537722f9abd9de321c787120489d09f34ba58065bd77ba9a84b6', 'upstream/APACHE-2.0-json-canonicalization.txt': '8c2088b148c0f4479ea3f2f627faae2565431e1b35dd9b0536164e4becbbea5c', 'upstream/NOTICE.txt': '80ed344d8fc5ba62ceebb7f4960e4de0c1d8ce9b4250ce81005826fbb9648f84'}
DECODED = [('arrays', 'e503b6d71d1afa595b1c74b1016445c944cd89f90418066b23de1aeda7d17563', '099601b171cafed97c333f8878d68e7f8c8f795412adb34b2fdcf0e7c7beac42'), ('french', '03676a951cd8753ac62589f72eb2105cc782c33425418cfe1d517c111f6e5d5a', 'd99d0ebdcb0033cb858cfa830ae46bc0fb3309413b271f1da828c89901a27ed5'), ('structures', 'd66893805be1784116af50af3110d08766c70a6b4aad93374723f72346e7aaa6', '605f65004ec2db7692522a0852c22f1c989e036d547e88963d1a3143cf3195d5'), ('unicode', '4621864e014d4a805a563f55b9ea20aba4a2d2dc09c7394f625496998c00702c', '0d99aad92a125196ff887876643fd3206786a84ddce2cee52ba4ad256d2381d3'), ('values', 'c4a041b503d6bc236036ef44db4dac499272f60fc22c40dc3b7a54870ba6f1c3', '2d5e01a318d0f0879ab568c4be289c8b1f64ef8921a53c6277d5e069978baacb'), ('weird', 'a3a905266bd4a49a969274ea69baa14ee0c4af0ead926d6fa2b7612b4af75387', '6af595a9aa80110b964b4de3f82a05fa6ae7423005019bacfa2620dddc4e94d1')]
def digest(data): return hashlib.sha256(data).hexdigest()
class UpstreamTests(unittest.TestCase):
    def test_vendored_file_digests(self):
        for name, expected in FILES.items(): self.assertEqual(digest((ROOT / name).read_bytes()), expected)
    def test_decoded_vector_digests(self):
        for name, a, b in DECODED:
            for folder, expected in [('inhex',a),('outhex',b)]:
                self.assertEqual(digest(bytes.fromhex((ROOT / 'upstream' / folder / (name + '.txt')).read_text())), expected)
    def test_upstream_vectors_byte_exact(self):
        for name, _, _ in DECODED:
            a, b = [bytes.fromhex((ROOT / 'upstream' / folder / (name + '.txt')).read_text()) for folder in ('inhex','outhex')]
            self.assertEqual(canonicalize(a), (b, []))
    def test_upstream_notice_files(self):
        license_text = (ROOT / 'upstream/APACHE-2.0-json-canonicalization.txt').read_text()
        notice = (ROOT / 'upstream/NOTICE.txt').read_text()
        self.assertIn('Copyright 2018 Anders Rundgren', license_text)
        self.assertIn('Licensed under the Apache License, Version 2.0', license_text)
        self.assertIn('32a48195b9b20fe67b1795e39e4509f14d860b45', notice)
        self.assertIn('json-canonicalization', notice)
