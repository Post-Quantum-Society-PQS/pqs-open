# SPDX-License-Identifier: Apache-2.0
"""Tests of gatemsg (GV-00). Offline: RPC is a recorded fake, never a live endpoint.

Every address, salt, name and key here is made up, generated from a fixed random seed in this file.
All LMS keys and signatures below are TEST VALUES (random bytes in the RFC 8554 layout), used nowhere else.

The 200 ABI cases compare against SHA-256 digests recorded once from Foundry's `cast abi-encode`:
    PQGATE_RECORD_CAST=1 python3 -m unittest test_gatemsg
prints the table (and checks gatemsg against cast); a normal run uses the table below and runs no program.
"""
import contextlib
import copy
import hashlib
import io
import json
import os
import random
import subprocess
import sys
import tempfile
import unittest
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gatemsg as gm  # noqa: E402  (puts signer/ on sys.path)
from keccak import keccak256  # noqa: E402

# ---------------------------------------------------------------- made-up test data (TEST VALUES)
R = random.Random(424242)


def maddr():
    return "0x%040x" % R.getrandbits(160)


def mhex(n):
    return "0x" + R.randbytes(n).hex()


def mk_lms_key(lms_type=6):
    """TEST VALUE: 56 random bytes in the RFC 8554 public key layout."""
    return "0x" + (lms_type.to_bytes(4, "big") + (3).to_bytes(4, "big") + R.randbytes(48)).hex()


H_TYPE = {10: 6, 15: 7, 20: 8}


def mk_lms_sig(q, h=10, ots=3, lms_type=None):
    """TEST VALUE: an RFC 8554 W4 signature of height h: u32 q, u32 otsType, C, y[67], u32 lmsType, path[h];
    C, y and path are random bytes."""
    return "0x" + (q.to_bytes(4, "big") + ots.to_bytes(4, "big") + R.randbytes(32 + 67 * 32)
                   + (lms_type or H_TYPE[h]).to_bytes(4, "big") + R.randbytes(32 * h)).hex()


def checksum(a: int) -> str:
    """EIP-55, written out here independently of gatemsg."""
    h = "%040x" % a
    d = keccak256(h.encode()).hex()
    return "0x" + "".join(c.upper() if int(d[i], 16) >= 8 else c for i, c in enumerate(h))


GATE, SAFE, TARGET, FACTORY = maddr(), maddr(), maddr(), maddr()
KEYS = [mk_lms_key() for _ in range(3)]
ZERO = "0x" + "00" * 20


# ---------------------------------------------------------------- ABI case generator (shared by record and check)
BASES = ["uint8", "uint64", "uint256", "address", "bool", "bytes16", "bytes32", "bytes"]
FIXED = ["bytes[]", "uint8[]", "uint32[]", "(address,uint256,bytes,uint256)[]"]


def gen_type(r, depth):
    pick = r.randrange(len(BASES) + len(FIXED) + (2 if depth < 2 else 0))
    if pick < len(BASES):
        return ("base", BASES[pick])
    if pick < len(BASES) + len(FIXED):
        return parse_fixed(FIXED[pick - len(BASES)])
    tup = ("tup", [gen_type(r, depth + 1) for _ in range(r.randint(1, 3))])
    return tup if pick == len(BASES) + len(FIXED) else ("arr", tup)


def parse_fixed(s):
    if s == "(address,uint256,bytes,uint256)[]":
        return ("arr", ("tup", [("base", "address"), ("base", "uint256"), ("base", "bytes"), ("base", "uint256")]))
    return ("arr", ("base", s[:-2]))


def render(t):
    if t[0] == "base":
        return t[1]
    if t[0] == "arr":
        return render(t[1]) + "[]"
    return "(" + ",".join(render(c) for c in t[1]) + ")"


def gen_value(r, t):
    if t[0] == "arr":
        return [gen_value(r, t[1]) for _ in range(r.randint(0, 3))]
    if t[0] == "tup":
        return tuple(gen_value(r, c) for c in t[1])
    name = t[1]
    if name.startswith("uint"):
        bits = int(name[4:])
        return r.choice([0, 1, (1 << bits) - 1, r.getrandbits(bits)])
    if name == "address":
        return r.getrandbits(160)
    if name == "bool":
        return r.random() < 0.5
    if name == "bytes":
        return r.randbytes(r.choice([0, 1, 31, 32, 33, r.randint(0, 100)]))
    return r.randbytes(int(name[5:]))


def cast_arg(t, v):
    if t[0] == "arr":
        return "[" + ",".join(cast_arg(t[1], x) for x in v) + "]"
    if t[0] == "tup":
        return "(" + ",".join(cast_arg(c, x) for c, x in zip(t[1], v)) + ")"
    if t[1] == "address":
        return "0x%040x" % v
    if t[1] == "bool":
        return "true" if v else "false"
    if isinstance(v, bytes):
        return "0x" + v.hex()
    return str(v)


def abi_cases():
    r = random.Random(20261207)
    cases = []
    for _ in range(200):
        types = [gen_type(r, 0) for _ in range(r.randint(1, 4))]
        cases.append((types, [gen_value(r, t) for t in types]))
    return cases


# sha256(abi.encode(...)) of each case, recorded from `cast abi-encode` (Foundry 1.8.7)
RECORDED = [
    "6468a2fbb4192516d7fd8091108d1a26a09a88ea897aa3410763bedd1ffaac27",
    "2b6be78423f76e0f2aa24e4faa2aeb690e0d50bf80270ead2fd12ebffc9ff6c9",
    "3114257a7b9c2d0a3011699501217162844826cdd2e9fefa65f3500d3200e118",
    "a18f1907239b47188d60449714e5d55dcedb1c42d2ee929b6b9919465b58fa8a",
    "4523cd35b976257f8e451f0bcc588953d234fb28498c88f675f8a58b17bda81e",
    "cd81a6f302078f5dae5d200047145e1887d71c7cb41196c5887d09a54f528339",
    "9cd8da2e6676e3cd69e9ecb9718820dc4a9ebfca0ccdb771aa06a9bd3c95adc9",
    "66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925",
    "a8a76c0b848798c0430972ebc1f6275f320f52393d3a094950bc91043b2b3d22",
    "7c90de4c9dadda29a8e3780ccee6c2a3a63a82b1c4ca7835ce41946b97af9707",
    "7e7166d04325422d6da015b185cb13266d57861fc7295185453da915bd052094",
    "94a711450b94d8b94fbc636246bbc6b8dcd30827c881949a6f49ad9058019f18",
    "e34b6eafc14683bc4b5874e7c94e936647fecd4453fa75f9b5c85d79d429060b",
    "6a0fa910ea878ff875372bdd88cbc49ebee6f7a7c50f0380ec1a460adc8c7024",
    "5aaa0d04011a8662c3843382865dfe1dc38e561451da37224472a4809fd0f7a7",
    "867ced56b5ac884718c282431a00843f7cf01d28de9e1d34fac98b932bd1c8e5",
    "a8dda287a502727bbbd258e34cf39868fe28691ef27a267188237525c87fbba0",
    "a0fea4a6c5961a021d9d9d20307813fb2f3525e6b4a5dd3e90b5970749934250",
    "663bb585eb27649f14777207b90501127b9c0659020700b4bca67abc3804a2fb",
    "1cca23f135d6a051c5bceab95d8bbc3983a92021783ffe3540c209f682c5c93b",
    "c7075078bc10597b8a6bf937a39ceffab217cf97913ca8573360eae7cc55797c",
    "5a846991de979a44d3e4614e829dc8da18fd060d60314628ceff896d06dfbfb8",
    "768f4c20a654cad41f070a31d5eec76cdb8508f304b4a5145ed8b3fab1f559e3",
    "4aa6b24dd2bb27af651a6425ab3d6f77b6e74661725d7997c39ea4e099a37aea",
    "4437f092b1105aa5a5095f0ec6d43220bfc2a687e91646cb6bc6c8617290d49d",
    "c66ade907357dfe14c5fe93f87bcee5819180a8395c3b4eafad640ff527e7946",
    "f2b307a96c92a645a18968e71d7f76533758c9b070aca2c2015497f22564cab2",
    "a1988ef40d1cdbb5199f373f845ba16889c7a2dbbb0024bc5d2acbe26ee67323",
    "4b4dcb0704e1196aa7d12754ece2868cd8ee4e81c7f9fd5288cb64ab10231b6b",
    "bb48dcdd0a0f20147bed26b45301d3a0542d41affc39b1a29d80a7e2574614ef",
    "90529d0f51f8f00b599853d6352d826a1de81f5ed4007c2c47057345a0f715df",
    "5f77b2f949885d4e6fd6334b06e413cbb0c15650ebe952f10410f2f141d99210",
    "24c377f694422fbf3cbc1ea6e23614913fe53831b47ad218e9bd3d85185a2c41",
    "e107c453ae29f19ca101ceaf9fbc6f49bb738e603041a920ba2bbd8273c9c6b3",
    "7ad9ca8142a0505d4e9727a95a80e3a1c6fb9e347607ede92d75042ba8c119e5",
    "5175f5922b01ef996c320c32ff14448d85ccb3d7f60237dd2eeeed53f724ac31",
    "58a906106f0ce6515e44d2af075792fb8c688b1b4e0f7bdfc2423912a8b55260",
    "24886641d29543e92fd810186aff926db174ef2ffa94d1530bdf5d778fe0fe35",
    "6473eff0e3168bdf366d4dd03081d76483a2edf0c93d495f146610de5efe7d0b",
    "d82c74373156aa277c27e5d9f7ca14cf8ee0bfa8acdc5c19f610bcb4a00cd887",
    "4a4ba47bdb11e271c031fde83d2e4a9d9173bd0d13d7c8d163b80ff2335b8f7a",
    "ec4916dd28fc4c10d78e287ca5d9cc51ee1ae73cbfde08c6b37324cbfaac8bc5",
    "32144589cbeabd69ebfead47cc623aebc62a21a045d2dcb277c7339bd7b41cb6",
    "fc944a5c3d177e2c053af6c9918c9a173a8fa62063cba20b7d384c774ae37382",
    "5175f5922b01ef996c320c32ff14448d85ccb3d7f60237dd2eeeed53f724ac31",
    "e4c1c6842a6932fbfee4178cbade526632cfb6704e6d0bdbae3bbea15baf7f84",
    "24fc18e22f4918d08748adcfa1b18cf7fe0a29b01455966a98b9e71645d7b951",
    "630f4640a9e89cd791b2ffbf850a6ea5c0575315d74c97965e2c33e9828b49fb",
    "b1dd4c39c63bf11ab11249aaf58d72a74c74172fdfe18883f4b994c31e0f077c",
    "b1ef4f7cd81505fa38758810040095fada3484a166b0924bb885438dfa19752f",
    "62b7b61663da2860defd22419ab9cae2c22f5f69455edf3fc8363e61863c202f",
    "15e3d5199c079c3de378aeae6734d48b29c046fb4d27431dda00d173ba960f98",
    "a1a350257d9b4dcf5799bb0b28a65270a553a752637a1bd17197c184ac429747",
    "6031e43e55e4f58f627139c28d9790817de65b2258718f11853f573ac5b386ff",
    "a9da2c617fad364913753f83ee24a08c5d9d397821690700382556b05884425c",
    "6bfe4c6d96c8b342e98126ea1688ac39ac50d8303f479c533d00d7ba397f6b58",
    "a41bd7d2618e0ba3420f12cd34f8694043721bb9cfc3769d8cd41f71a6e46f5a",
    "29608e7a6831e3229bda17026777f329ad3d8b13d96ec583b3c59260f05ace21",
    "8bfc3858a90c78bbf356c10ee85fd35a645d0bc0d7e2e3ea841d05b84fbf47f5",
    "6947fbb2156a37b09eda8597f032d0fd16f58450b698875fb9f8c580d193f04d",
    "8298d0507e012f970c905b6cbd51fbf258d90bb7ee3114d6b6e5a19b78802cef",
    "776da077cc61195eae3766e139057cc047fc0040ff9038d63bf31c0ce1210cc9",
    "6eb6ca8ca82393f5f5a68b971ea238ed87079f0b67d74d89fea767276692cf17",
    "3cc623bf5f9960d0419d85dddca79358536f2747429b92d750191884e7ae27da",
    "69a384b6bec9782c2130c2f96ef7b8f489f72ab3e2cc86bc2f8d24d6bf0bdb2b",
    "8ab86ba4b6108b3c1dd73396b2a5c13d6cd4af154b2540110730c01914c7403f",
    "ac5f69ea7576dfe3d42757c9dc7780ef8f7425536a43522eb27b81ee231aa8a0",
    "657df0e2bfbb2f0e751b068c1a95ef02f88cca88633217e50c75beda7ed558e6",
    "98673b03417601131e2886c799e4894c02708a2b112cda61282ff2aa2be299a4",
    "d38232b9c1e66896abd13604c52d9b8c1b7e42badba2223bf3c6c708e56cb7e6",
    "04c3e7773c911cf1d812405287fc07aedb2973d0ff60f64f5d9aaa7ac540ecfc",
    "215e0697017b58f6b728afe86a03952515b5e4695eb3cb904135cbc9b5783a89",
    "bfec66b3c9165e53db7cd38cd8cb10d5709b3f4d67b0d23bc0820ab25c5e9095",
    "4750bf22a334a68eca5133f0ccba1eafb538585bbbb98c161870d3e621e335d3",
    "c599bab05c3c627b9af7c74152774a10ce529e2952471df5cac3a2e91f5894f7",
    "73934aad432d6227b5ac65c9a4872a11a211dcd05464a245401592d7b180d522",
    "0a241c55c7360403b1419e50884c38cb6512d23cbe7f1eba472b02dc4356c300",
    "71d435ee226f2b47a9f1c6f7dfa550faee4da7981b89bf0397b0159d4589a929",
    "ec4916dd28fc4c10d78e287ca5d9cc51ee1ae73cbfde08c6b37324cbfaac8bc5",
    "46fb5edc65e3bb5b11ba44764214b8299e64afad76ef65c729316bb75752281e",
    "e0e2611ad077d095664aa71d917726cf9bfac41aacfb5e11e9aff4e99f602bb8",
    "92f1b7f41cae45833fbd2178b3467b3b89cced35c9a510045a1c07a5272158cb",
    "8a4b3f70684af23174863e921c03478d4e90b9597ac30c4eb017dbcfa98c4580",
    "232ac048a55d23432573c00baa0fdea45c714303629cc4f9ea23b2b1cd08ae4c",
    "eb42bf68a9e383920b8b103b7a770935bff1926ef9b06e536d2b3eb575829db5",
    "b408ddc83ede60f08dc1bd5636663aedf378d8f8087d4469a737a159a953e5d7",
    "07bae97f0e11bc7015ee93ce43079f563a19455a2529b0a3e6c0b233a592e5bf",
    "6ea8e389a8362d630fe2a9c2ef7e538eeb2eea17a1945bb827bb0301774e694d",
    "8b507b2ef1b9ff47ff6251b8a16a797da5bbff6084f041b8ea9d3dd6bc1b7242",
    "61676ee4f6aa1c7f7554fd2064f87ab8414cb7ee09255f5aab77c87696cd02be",
    "48cb2625c22cbe49ee55cbdbd528ce3f0a85bfff672c70916b212e58c7bc72e2",
    "8a1cfe3fbb186aa3d7a4d512d7037d6bdd7361aae3e2baaef839efb2437e413f",
    "3feea9dc6c1378f245d39743ab63b61416989472d15e40791ebe3223b8013d52",
    "aa8d0893dec5137cb7beae5f0c9815acd42ef27b8774e67d4a57e38bfe9d3bc7",
    "0338081fc957e666dde95fe30cf0eb93bd0dd37898ad3d547e15aab643397ac4",
    "34b559aea42bedc785512d6465a1d3a9e7486214e76f0b218b46a703d9453d36",
    "4c3224931741804c3e9605bfdf8e53eec4f4e69fedce242ff59b087602992997",
    "33cd52432434a07c373f9461af599d7c199682114950269cc4edecc66437032e",
    "972d8d07c1e8ca9719f6d7f88c5d891d3bea49de5a02c2d6a73d2dd0b665fdd3",
    "de77756a9094c4d8f41fc824bb0bcfacefc572f80e52915098ae9dad2caaceef",
    "15bc71417002184a38db65616ed40730aff8c94343e5fd0fa014cf11f383b997",
    "575af1fdce79a18c156eb53e9fae5b51000213bb343628b712515489558df7b7",
    "9102f10542f10c3f8d0e6beab8952bee0cde54347842ea00f80104a5e530f5c5",
    "ec4916dd28fc4c10d78e287ca5d9cc51ee1ae73cbfde08c6b37324cbfaac8bc5",
    "2c16fff392b957fb170a96155f3190fd64dde234b051e5b2b1b614303367e1ac",
    "ec4916dd28fc4c10d78e287ca5d9cc51ee1ae73cbfde08c6b37324cbfaac8bc5",
    "d588052b5abf7519888427b46b6fb27a32f9b124161e2bb4ab3dab9ea913b4eb",
    "d8b5411d1450161289e0fc30cf873c1d50003e0b7f2769dfaf233615e7a60647",
    "5441aee4f326baab431a0494954dd872d3ecfd1f0c656d31ee4904961ac67beb",
    "8a9b89489c219f78da0f350398c923f1c7be6e55ec841c7c1e687c99c3868ecb",
    "681020d1ca32b983eeb9262df026c195db8c254659c5961740dab8b6904664e5",
    "aa71cd50d838cfeda719ab5dbb860b58eb89024350a58b06fcfd2927307935b0",
    "fc54a930b503dcf845a7869add9cc6bb47ce9f0a34aa3c8b68d65b05bac9e090",
    "343c98d82778ceb48bf7f3e0a37ba241c08fac6a3c44577d9bfd206158787fdd",
    "e38bd33ea88f2c79cb68e8b098f5465834d54a02f8046fc979f3720202da87cd",
    "1cca23f135d6a051c5bceab95d8bbc3983a92021783ffe3540c209f682c5c93b",
    "2d4d5a67ec138a225471d12d4aa10dc7aeb3e597d4709dda954b2f003ec52751",
    "1f4f6c2557ccfcff8591ce9ecd25df2377f3395d4c9441ed377a1cd24faec98b",
    "bb12f0b2420c171ebbfdb0d85467c0f7ad14e87108772896581fa9a691ae7df8",
    "f69fdacf8c20d48d2cddaedc303371ef549ddf109bba72a35b6e789d7a90b1be",
    "4733628672ccd2b2ff9aeb2174cbe9f57566d6231658d74e2d9f016284c3ebb6",
    "ddeb0b3638acc8ada9c2babbb5880c46d1221d0e182de2aaefeb048aae054aeb",
    "97a70796a07cee08b6caa7f4d31933ada506296f9cb4286907cfa623c4c6d060",
    "3feea9dc6c1378f245d39743ab63b61416989472d15e40791ebe3223b8013d52",
    "831b38c39c14edcca938873bb69d3389bba2d0c5c1b22be88d1066618b838348",
    "045ab9888971a24cbb74cefdf6432f00739c70fa644251906e4d3fc15d10f4ec",
    "caaa039818a405f922ce3849cab6272682c5f315e0fe56bccf308a321c8135aa",
    "66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925",
    "fdc853a2570c2fdf806e152f7a4fec3927efe4c662f795d0cb70732afd44554f",
    "29dc1f419bc011a717966a4ec5b74373debd88a3a5ed32d5e8c8937876837f25",
    "8e73acd8baf43cd8d2a4328cad03d412a96f685f0ffacf8321195fb190162ad4",
    "4f8d440f14bac10068f1a3e830720c6c5a935b83c5b0b484cba54695d8154f75",
    "8ba07a63ab9d6610dd9e65866a244ae4f48a97388b7668b9091fde50c6baa5c1",
    "80bde68ff7a5c7ec593834e545d626216d22d9a96d32448b997f3419f25f0176",
    "2a4aabd4b858dd7aa0a1aaac3212caadc66c5340c64977bbf90b79baeef9d1eb",
    "a9a4732444b0ce2715491d077d1fa4fcda2d4569fd5c039de7c7e1355f1735d9",
    "61bd64fa658beb7ead5b2f446a89c86d5060c7fa4d13df5db9831f2d4eccfc61",
    "0613e3b2a530f9f9e92b3c9cdd331c727e2744c9caaba7e49de27a2f9fac0fa3",
    "6fd5a8ec9492bb78e8a04a758859cc3b64fc3bb1108425388ab744770afec8f7",
    "acc2f7b08c5f71d100c1a7248572ba5d62b5af1b4bca1be748e7080ae90867cf",
    "2c8fa7607df8140715b3a0cdf58b8930cad2e609fb487890843b1c0e9c412965",
    "7a766d95f4e14b3b274de07f588531bfcc1297a666e16cdc1dc220001efe5e98",
    "680041cf8d7e6b1e98b3c23da7b0a0e8e1a212257cae60d230d2c14959cbf4cb",
    "4f24b4b48e9bb0a4eb30ab7c38f2c59e770cd1b82d843ba5138ebee146078be0",
    "2e474d38eff6b0489c31667f29e6d3d8aff15224a9ec52cb6e54408dee60d66d",
    "516b8463dcca6007f3b2dcebe588a44adc91a9eb89c53864ffd18c2072c3118d",
    "0ba80815ca47794ac08b212ce45a84b731e7b8c3ecc2510b1080d03b7872efb8",
    "d4dcee02b97403306dcf4a072ec23ee9987ad4b8c43cf87fff9b2d14f33603f8",
    "60f9ca40b771fc97dd45423e98463ab5d5e515ce9b4fdfac5d90be969a8ab030",
    "8a45dc34dfce6f5369ad3a303e4be0e17194c76eda736a2fac634b6b0ae8704b",
    "7c40b0b5bab2341f4dfe8d70efcc417b3d169ff4ccdb32a7d0954b74cca595f5",
    "ed811e2bdbbd309b25bf03d4c9750601b952b8c9dc5066f8406a9407e6d82b38",
    "031c8808dcc9c6451b9a61b9e0bffa02ea6efaeb9ce7cf7fd8aa52c6a0e87a84",
    "9b77595daccb1431d4c7ed9185842db04ce2befb9edd661e225698400c00a6b1",
    "66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925",
    "f4160efe044628cfdd8298eaa6a9707fdccc9b05f82d7ceba2d13bd2b1ce0951",
    "0919e629f0867a46fbf2dfcf1cb2074fa93dc6a4e55c1f272f60923961efb33a",
    "df45be0b0d6496c003941691fc8e576b544c0cdbda53bb739cb959f3328a1475",
    "7ce3cb5ec5762aebedd9b7d100a938f55b97d048d5b8fe4697cf1004b0e1f3be",
    "ec4916dd28fc4c10d78e287ca5d9cc51ee1ae73cbfde08c6b37324cbfaac8bc5",
    "2bad49f73c2ecb7c6630d0a718eff0db73ea95e2e975b93bb7ae0a7753aee1fd",
    "d994df7a1bf5cd8d2203491caa315fe0bcaef3db608299a8e7877a20ce9c9d81",
    "46d2d205f8eeb2a977ff204731cae4739e6707d7021b175e6ac00ecaf452056c",
    "d900e95d7dd7dddfb2fe50a1e1c971664083d365e98da1fa6dbfca61280c2b4e",
    "7948b6ba7085fbf43c2243be625f8dd395009746ecf0beac4f4af39b87755791",
    "9dd92c346da8a58dfaef8807610fa2dea18e6edbbd784651f42c42ee6450ec52",
    "68b44fa7db7e1a8ea071039963529e62c2c9f3f8dc954239d99bbe6a6e1d67d7",
    "2b75fdb95af6eb4460802a14e67c1664441a0b774d8ecd84b48548c08a5e5902",
    "317dc07b5b45b47f2ddb70e704c0742ef91e114291c910c61e8e67d1579a6469",
    "da43d52ecd45aaeee1cd65aa447d1946d27a924415d1ff77f706c3ffeaf53488",
    "32b39560249799f37649dd4514ba3c1629b155112fbc0816238b54fdaf68daf1",
    "7ba35ba3d30b90378331e1b72f1e37b14a6a0dfa6e42464e4a5a17c12ef5c56c",
    "1cca23f135d6a051c5bceab95d8bbc3983a92021783ffe3540c209f682c5c93b",
    "3a625b03d41d7b405f74a94c9ff8333d9f432b92b4ccc3d3903fd52cf8a02dd7",
    "5fe72842cf96777a5fc68a651c5a557fdc32fe13df85be502c0d7b39a5a9dfa7",
    "b6a7e27e592383aa7ebf04b0cbbd244c1b494896e2aa378aa55f6428c03fedfc",
    "fe6f6641d7fb8022930264222a9c34b5010ed331284fb3105e70f6b7d10f16a9",
    "961ce60e43b4fe8d1f586b925c1000885bdfae433e6c1e03ef888c7d60d1a634",
    "f401a3ffc0e9e5c731e058fcddfc7a338449f53da75afa1c3a93c711e63822a9",
    "afcb6ba21a32ef8961635c64b97c6078676a33e549300a818f2c898c49b29333",
    "3821278143693a5096facc7b7aede925b343bf8f870c02993e4184a219f02ec6",
    "1cca23f135d6a051c5bceab95d8bbc3983a92021783ffe3540c209f682c5c93b",
    "9a79c28cc5e645e3030127bfe0da24cc346b7a63a0a3b9c54f7c1408b570e117",
    "a29793c2435f8946d056cfe4f6aed1769d982cdbbd1cd6e245dbf75a0544bc10",
    "c5cd7e7dace44e391a92d28b6f04a721dbf43d3a0439fbad78da187891d78582",
    "ece76036487c9f73feeee8b32221b7fc3f156290f4493da00cff0d689fef9d78",
    "6facd1a0213138035742a6d5e015da448416a687901d65203734f2cb667686b7",
    "f430c1ff27b19c99d70e9e3036fbeeb75b166426e56f57e9b2aa79928afd2ec3",
    "1cca23f135d6a051c5bceab95d8bbc3983a92021783ffe3540c209f682c5c93b",
    "e9ed6b7c78c24e5fbac7f868a1e73d45bd7cc7e3b92571b4d77b7bea1caa4fff",
    "bbd864ef7d55bd11d56b015d2fb173b0e2852de66e7dc14161d2bde20df1a901",
    "cd5236774676269548eda0b53659b00336773bd1af31e0f71d4a4577a901995d",
    "03d43a490137f513921bb9058cb73538bf68dd7224135f2e2f10fe01d96e657f",
    "b49fce5276659ea350fc203338b63a77303a1726147b6021bb1439db5be64aa7",
    "5817e90a3fc87c56e592ceb25e50b31404c79f961183650f7de5cf15dd348f53",
    "e25d7a9a67ce08a44a50a500e580c2bdb19d9ae1491b02e2a32ae0fb743b6133",
    "c8c3eb0c768f75453a3414fcc40d85a028e18d81c0b59e5a34014e21a52af67b",
    "bace0a6c0634c381a9987edcb46f3a5cf6a6125dd8525bbaf6e410f7fda26626",
    "90ef2adfcf82c670f9747ba3cfb91945c19e1fd963afb5b4191dae5219708b62",
    "af89b006c590fcd936b1a33df2fc8f93d496954d2ae2135240b7e5305bf8c76a",
]


# ---------------------------------------------------------------- helpers
def write(obj_or_text):
    fd, path = tempfile.mkstemp(suffix=".json")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(obj_or_text if isinstance(obj_or_text, str) else json.dumps(obj_or_text))
    return path


def set_path(obj, path, value):
    for p in path[:-1]:
        obj = obj[p]
    obj[path[-1]] = value


def del_path(obj, path):
    for p in path[:-1]:
        obj = obj[p]
    del obj[path[-1]]


def leaf_paths(obj, prefix=()):
    """Every dict field path in obj, nested objects and lists of objects included."""
    out = []
    items = obj.items() if isinstance(obj, dict) else enumerate(obj) if isinstance(obj, list) else []
    for k, v in items:
        if isinstance(obj, dict):
            out.append(prefix + (k,))
        if isinstance(v, (dict, list)):
            out += leaf_paths(v, prefix + (k,))
    return out


class Base(unittest.TestCase):
    def tearDown(self):
        for p in getattr(self, "_files", []):
            os.unlink(p)

    def path(self, obj):
        p = write(obj)
        self._files = getattr(self, "_files", []) + [p]
        return p

    def refused(self, obj, kind, code=1):
        with self.assertRaises(gm.GateError) as cm:
            gm.load(self.path(obj), kind)
        self.assertEqual(cm.exception.code, code, cm.exception.message)

    def check_kind(self, kind, example, bad, optional=(), nullable=()):
        """example loads unchanged; every field missing, an extra field at every object level,
        and each listed bad value (path -> values) are refused with code 1."""
        self.assertEqual(gm.load(self.path(example), kind), example)
        for path in leaf_paths(example):
            if path in optional:
                continue
            m = copy.deepcopy(example)
            del_path(m, path)
            self.refused(m, kind)
        for path in [()] + [p for p in leaf_paths(example) if isinstance(self.get(example, p), dict)]:
            m = copy.deepcopy(example)
            self.get(m, path)["extraField"] = "1"
            self.refused(m, kind)
        for path, values in bad.items():
            for v in values:
                m = copy.deepcopy(example)
                set_path(m, path, v)
                with self.subTest(path=path, value=v):
                    self.refused(m, kind)

    @staticmethod
    def get(obj, path):
        for p in path:
            obj = obj[p]
        return obj


BAD_ADDR = [maddr()[:-1], maddr() + "00", 12, None, "0X" + "11" * 20, "0x" + "g" * 40]
BAD_H32 = ["0x" + "ab" * 31, "0x" + "AB" * 32, "ab" * 32, 1, None]
BAD_DEC = ["-1", "+1", "", " 1", "1 ", "1_0", "0x1", "01", 1, 1.0, None, True, "\u0661"]


# ---------------------------------------------------------------- tests
class Constants(unittest.TestCase):
    def test_tags_are_padded(self):
        self.assertEqual(gm.TAG_ACTION, b"pq-gate/action/v1".ljust(32, b"\0"))
        self.assertEqual(gm.TAG_PQONLY, b"pq-gate/pq-only/v1".ljust(32, b"\0"))
        self.assertEqual(gm.TAG_POP, b"pq-gate/signer-key/v1".ljust(32, b"\0"))
        self.assertEqual(gm.FACTORY_DEPLOYER_SALT, b"pq-gate/factory/v1".ljust(32, b"\0"))
        self.assertEqual(gm.pad32("x"), b"x" + b"\0" * 31)
        self.assertEqual(gm.RESERVED_LEAVES, 32)
        self.assertEqual(gm.MAX_DEADLINE_AHEAD, 604800)

    def test_pad32_refuses_long_text(self):
        gm.pad32("a" * 32)
        with self.assertRaises(ValueError):
            gm.pad32("a" * 33)

    def test_selector_known(self):
        self.assertEqual(gm.selector("transfer(address,uint256)").hex(), "a9059cbb")

    def test_fingerprints_are_sha256(self):
        self.assertEqual(gm.fingerprint(b"abc"), hashlib.sha256(b"abc").digest())
        key = bytes.fromhex(KEYS[0][2:])
        self.assertEqual(gm.key_fingerprint(key), hashlib.sha256(key).digest())

    def test_error_carries_code(self):
        e = gm.GateError(4, "nonce moved")
        self.assertEqual((e.code, e.message, str(e)), (4, "nonce moved", "nonce moved"))


class Abi(unittest.TestCase):
    def test_abi_encode_200_recorded_cases(self):
        cases = abi_cases()
        if os.environ.get("PQGATE_RECORD_CAST") == "1":
            table = []
            for types, values in cases:
                sig = "f(" + ",".join(render(t) for t in types) + ")"
                out = subprocess.run(["cast", "abi-encode", sig] + [cast_arg(t, v) for t, v in zip(types, values)],
                                     check=True, capture_output=True, text=True).stdout.strip()
                table.append(hashlib.sha256(bytes.fromhex(out[2:])).hexdigest())
            print("RECORDED = [\n" + "".join(f'    "{d}",\n' for d in table) + "]")
        else:
            table = RECORDED
        self.assertEqual(len(table), 200)
        for i, ((types, values), digest) in enumerate(zip(cases, table)):
            with self.subTest(case=i, types=[render(t) for t in types]):
                got = gm.abi_encode([render(t) for t in types], values)
                self.assertEqual(hashlib.sha256(got).hexdigest(), digest)

    def test_abi_encode_known_layouts(self):
        w = lambda n: n.to_bytes(32, "big")  # noqa: E731
        self.assertEqual(gm.abi_encode(["uint8", "bool"], [7, True]), w(7) + w(1))
        self.assertEqual(gm.abi_encode(["bytes"], [b"\x01\x02"]), w(32) + w(2) + b"\x01\x02".ljust(32, b"\0"))
        self.assertEqual(gm.abi_encode(["bytes"], [b""]), w(32) + w(0))
        self.assertEqual(gm.abi_encode(["bytes"], [b"a" * 32]), w(32) + w(32) + b"a" * 32)
        self.assertEqual(gm.abi_encode(["(uint8,uint8)", "uint8"], [(1, 2), 3]), w(1) + w(2) + w(3))
        self.assertEqual(gm.abi_encode(["uint8[]"], [[5, 6]]), w(32) + w(2) + w(5) + w(6))
        self.assertEqual(gm.abi_encode(["bytes4"], [b"\xde\xad\xbe\xef"]), b"\xde\xad\xbe\xef" + b"\0" * 28)

    def test_abi_encode_refuses_bad_values(self):
        bad = [(["uint8"], [256]), (["uint8"], [-1]), (["uint8"], [True]), (["uint256"], [1 << 256]),
               (["address"], [1 << 160]), (["bool"], [1]), (["bytes32"], [b"\0" * 31]), (["bytes16"], [b"\0" * 32]),
               (["bytes"], ["ab"]), (["bytes"], [bytearray(b"a")]), (["uint8[]"], [7]), (["(uint8,uint8)"], [(1,)]),
               (["uint8", "uint8"], [1]), (["uint7"], [1]), (["bytes33"], [b"\0" * 33]), (["bytes0"], [b""]),
               (["int256"], [1]), (["string"], ["a"]), (["uint08"], [1]), (["uint264"], [1]),
               (["(uint8)"], [7]), (["(uint8"], [(1,)])]
        for types, values in bad:
            with self.subTest(types=types, values=values), self.assertRaises(gm.GateError) as cm:
                gm.abi_encode(types, values)
            self.assertEqual(cm.exception.code, 1)

    def test_abi_distinct_inputs_distinct_bytes(self):
        # an empty bytes and a one-zero-byte bytes, and an empty array and an array of one empty item, differ
        self.assertNotEqual(gm.abi_encode(["bytes"], [b""]), gm.abi_encode(["bytes"], [b"\0"]))
        self.assertNotEqual(gm.abi_encode(["bytes[]"], [[]]), gm.abi_encode(["bytes[]"], [[b""]]))


def mkcall(target, data, value=0, min_gas=250000):
    return gm.Call(int(target, 16), value, data, min_gas)


ACTION_TYPES = ["bytes32", "uint256", "address", "address", "uint64", "uint64", "(address,uint256,bytes,uint256)[]"]


class Messages(unittest.TestCase):
    def test_action_message_layout(self):
        g, s, t = (int(a, 16) for a in (GATE, SAFE, TARGET))
        calls = [gm.Call(t, 0, b"\x12\x34\x56\x78", 250000)]
        self.assertEqual(gm.action_message(1, g, s, 7, 1800000000, calls),
                         gm.abi_encode(ACTION_TYPES, [gm.TAG_ACTION, 1, g, s, 7, 1800000000, [(t, 0, b"\x12\x34\x56\x78", 250000)]]))
        self.assertEqual(gm.pq_only_message(1, g, 2, 7, 1800000000),
                         gm.abi_encode(["bytes32", "uint256", "address", "uint8", "uint64", "uint64"],
                                       [gm.TAG_PQONLY, 1, g, 2, 7, 1800000000]))
        key = bytes.fromhex(KEYS[1][2:])
        self.assertEqual(gm.pop_message(1, g, 3, key),
                         gm.abi_encode(["bytes32", "uint256", "address", "uint8", "bytes"], [gm.TAG_POP, 1, g, 3, key]))

    def test_action_message_words(self):
        # word by word, so a wrong field order in action_message cannot also hide in abi_encode
        g, s, t = (int(a, 16) for a in (GATE, SAFE, TARGET))
        m = gm.action_message(5, g, s, 9, 1800000001, [gm.Call(t, 3, b"\xaa", 77)])
        words = [int.from_bytes(m[i:i + 32], "big") for i in range(0, len(m), 32)]
        self.assertEqual(m[:32], gm.TAG_ACTION)
        self.assertEqual(words[1:8], [5, g, s, 9, 1800000001, 7 * 32, 1])
        self.assertEqual(words[8:14], [32, t, 3, 128, 77, 1])
        self.assertEqual(m[14 * 32:], b"\xaa" + b"\0" * 31)

    def test_key_only_exact(self):
        g = int(GATE, 16)
        sel = {n: gm.selector(s) for n, s in [("add", "addSigner(uint8,bytes,bytes)"),
                                               ("rep", "replaceSignerKey(uint8,bytes,bytes)"),
                                               ("rem", "removeSigner(uint8)"), ("thr", "setThreshold(uint8)")]}
        self.assertFalse(gm.key_only(g, []))
        for s in sel.values():
            self.assertTrue(gm.key_only(g, [gm.Call(g, 0, s + b"\0" * 32, 1)]))
            self.assertTrue(gm.key_only(g, [gm.Call(g, 0, s, 1)]))
        ok = gm.Call(g, 0, sel["thr"] + b"\0" * 32, 1)
        self.assertTrue(gm.key_only(g, [ok, gm.Call(g, 0, sel["rem"], 1)]))
        wrong = [gm.Call(g, 1, sel["thr"], 1), gm.Call(g, 0, sel["thr"][:3], 1), gm.Call(int(TARGET, 16), 0, sel["thr"], 1),
                 gm.Call(g, 0, gm.selector("scheduleClassicalChange(address)") + b"\0" * 32, 1), gm.Call(g, 0, b"", 1)]
        for c in wrong:
            with self.subTest(call=c):
                self.assertFalse(gm.key_only(g, [c]))
                self.assertFalse(gm.key_only(g, [ok, c]))
                self.assertFalse(gm.key_only(g, [c, ok]))

    def test_init_hash_formula(self):
        salt = bytes.fromhex(mhex(32)[2:])
        keys = tuple(bytes.fromhex(k[2:]) for k in KEYS)
        init = gm.GateInit(int(SAFE, 16), 2, 1209600, 2592000, keys)
        self.assertEqual(gm.init_hash(salt, init),
                         keccak256(gm.abi_encode(["bytes32", "(address,uint8,uint32,uint32,bytes[])"],
                                                 [salt, (int(SAFE, 16), 2, 1209600, 2592000, list(keys))])))

    def test_calldata_selectors_and_args(self):
        # selectors recorded from `cast sig`; args as the contract's ABI (§5.1.4, §5.1.7)
        g, t = int(GATE, 16), int(TARGET, 16)
        calls = [gm.Call(t, 0, b"\x01\x02\x03\x04", 1000)]
        sigs = [(0, b"\x11" * 5), (2, b"\x22" * 3)]
        ex = gm.execute_calldata(7, 1800000000, calls, sigs)
        self.assertEqual(ex[:4].hex(), EXECUTE_SELECTOR)
        self.assertEqual(ex[4:], gm.abi_encode(["(uint64,uint64,(address,uint256,bytes,uint256)[])", "(uint8,bytes)[]"],
                                               [(7, 1800000000, [(t, 0, b"\x01\x02\x03\x04", 1000)]), sigs]))
        pq = gm.execute_pq_only_calldata(2, 7, 1800000000, sigs)
        self.assertEqual(pq[:4].hex(), EXECUTE_PQ_ONLY_SELECTOR)
        self.assertEqual(pq[4:], gm.abi_encode(["uint8", "uint64", "uint64", "(uint8,bytes)[]"], [2, 7, 1800000000, sigs]))
        keys = tuple(bytes.fromhex(k[2:]) for k in KEYS)
        salt = b"\x05" * 32
        init = gm.GateInit(g, 2, 259200, 0, keys)
        dep = gm.deploy_calldata(init, salt, [b"\x33", b"\x44"])
        self.assertEqual(dep[:4].hex(), DEPLOY_SELECTOR)
        self.assertEqual(dep[4:], gm.abi_encode(["(address,uint8,uint32,uint32,bytes[])", "bytes32", "bytes[]"],
                                                [(g, 2, 259200, 0, list(keys)), salt, [b"\x33", b"\x44"]]))

    def test_safe_tx_hash_structure(self):
        w = lambda n: n.to_bytes(32, "big")  # noqa: E731
        safe, to, tok, ref = (int(maddr(), 16) for _ in range(4))
        data = bytes.fromhex(mhex(70)[2:])
        tx = {"to": "0x%040x" % to, "value": "5", "data": "0x" + data.hex(), "operation": 1, "safeTxGas": "11",
              "baseGas": "12", "gasPrice": "13", "gasToken": "0x%040x" % tok, "refundReceiver": "0x%040x" % ref, "nonce": "42"}
        typehash = keccak256(b"SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,"
                             b"uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)")
        struct = keccak256(typehash + w(to) + w(5) + keccak256(data) + w(1) + w(11) + w(12) + w(13) + w(tok) + w(ref) + w(42))
        domain = keccak256(keccak256(b"EIP712Domain(uint256 chainId,address verifyingContract)") + w(31337) + w(safe))
        self.assertEqual(gm.safe_tx_hash(31337, safe, tx), keccak256(b"\x19\x01" + domain + struct))


# recorded from `cast sig` (Foundry 1.8.7)
EXECUTE_SELECTOR = "69b95dd9"
EXECUTE_PQ_ONLY_SELECTOR = "607a8530"
DEPLOY_SELECTOR = "c12ac993"


class Num(unittest.TestCase):
    def test_num(self):
        self.assertEqual(gm.num("7", 64), 7)
        self.assertEqual(gm.num("0", 8), 0)
        self.assertEqual(gm.num("0x1f", 64), 31)
        self.assertEqual(gm.num("0x1F", 64), 31)
        self.assertEqual(gm.num(str((1 << 64) - 1), 64), (1 << 64) - 1)
        self.assertEqual(gm.num("0x" + "ff" * 8, 64), (1 << 64) - 1)
        for bad in ["-1", "+1", "", "0x", " 7", "7 ", "7\n", "1_0", "01", "0X1", "1e3", "\u0667", str(1 << 64),
                    "0x1" + "0" * 16, 7, None, True, "0x-1"]:
            with self.subTest(bad=bad), self.assertRaises(gm.GateError) as cm:
                gm.num(bad, 64)
            self.assertEqual(cm.exception.code, 1)


# ---------------------------------------------------------------- file examples (made-up values)
def ex_init():
    return {"version": "pq-gate/init/1", "chainId": "31337", "factory": FACTORY, "salt": mhex(32), "classical": SAFE,
            "threshold": 2, "dropDelay": "1209600", "hatchDelay": "2592000", "lmsKeys": list(KEYS),
            "names": ["Alder", "Birch", "Cedar"]}


def ex_calls():
    return {"version": "pq-gate/calls/1",
            "calls": [{"target": TARGET, "value": "0", "data": "0x12345678", "minGas": "250000"},
                      {"target": checksum(int(GATE, 16)), "value": "0", "data": "0x", "minGas": "0"}]}


def n256(x):
    return gm.num(x, 256)


def req_calls(req):
    return [gm.Call(int(c["target"], 16), n256(c["value"]), bytes.fromhex(c["data"][2:]), n256(c["minGas"]))
            for c in req["calls"]]


def req_message(req):
    if req["kind"] == "action":
        return gm.action_message(n256(req["chainId"]), int(req["gate"], 16), int(req["classical"], 16),
                                 n256(req["nonce"]), n256(req["deadline"]), req_calls(req))
    return gm.pq_only_message(n256(req["chainId"]), int(req["gate"], 16), req["op"], n256(req["nonce"]),
                              n256(req["deadline"]))


def with_fp(req):
    req["fingerprint"] = "0x" + hashlib.sha256(req_message(req)).hexdigest()
    return req


def ex_request(classical=None):
    return with_fp({"version": "pq-gate/request/1", "kind": "action", "chainId": "1", "gate": GATE,
                    "classical": classical or SAFE, "nonce": "7", "deadline": "1800000000",
                    "calls": [{"target": TARGET, "value": "0", "data": "0x12345678", "minGas": "250000"}],
                    "op": None, "note": "rotate slot 2"})


def ex_pq_request():
    return {"version": "pq-gate/request/1", "kind": "pq-only", "chainId": "1", "gate": GATE, "nonce": "7",
            "deadline": "1800000000", "op": 2}


def ex_sig(slot=2, nonce="7", fp=None, kind="action", q=41, h=10):
    return {"version": "pq-gate/sig/1", "kind": kind, "chainId": "1", "gate": GATE, "nonce": nonce, "slot": slot,
            "lmsId": mhex(16), "q": q, "fingerprint": fp or mhex(32), "lmsSig": mk_lms_sig(q, h)}


def mk_bundle(req, slots=(0, 2)):
    """A bundle whose every derived field is recomputed from req and the signatures."""
    fp = "0x" + hashlib.sha256(req_message(req)).hexdigest()
    sigs = [ex_sig(s, nonce=str(n256(req["nonce"])), fp=fp, kind=req["kind"]) for s in slots]
    pairs = [(x["slot"], bytes.fromhex(x["lmsSig"][2:])) for x in sigs]
    nonce, deadline = n256(req["nonce"]), n256(req["deadline"])
    if req["kind"] == "action":
        data = gm.execute_calldata(nonce, deadline, req_calls(req), pairs)
    else:
        data = gm.execute_pq_only_calldata(req["op"], nonce, deadline, pairs)
    safe_tx = None
    if req["kind"] == "action" and int(req["classical"], 16):
        safe_tx = {"safe": req["classical"], "safeVersion": "1.4.1", "chainId": "1", "to": req["gate"], "value": "0",
                   "data": "0x" + data.hex(), "operation": 0, "safeTxGas": "0", "baseGas": "0", "gasPrice": "0",
                   "gasToken": ZERO, "refundReceiver": ZERO, "nonce": "12"}
        safe_tx["safeTxHash"] = "0x" + gm.safe_tx_hash(1, int(req["classical"], 16), safe_tx).hex()
    return {"version": "pq-gate/bundle/1", "chainId": "1", "gate": req["gate"], "kind": req["kind"], "request": req,
            "fingerprint": fp, "signatures": sigs, "gateCalldata": "0x" + data.hex(), "safeTx": safe_tx}


def pop_fp(pop):
    msg = gm.pop_message(n256(pop["chainId"]), int(pop["gate"], 16), pop["slot"], bytes.fromhex(pop["lmsKey"][2:]))
    return "0x" + hashlib.sha256(msg).hexdigest()


def ex_pop():
    key = mk_lms_key(7)
    pop = {"version": "pq-gate/sig/1", "kind": "pop", "chainId": "1", "gate": GATE, "slot": 3,
            "lmsId": "0x" + key[2 + 16:2 + 48], "q": 0, "fingerprint": mhex(32), "lmsSig": mk_lms_sig(0, 15),
            "lmsKey": key, "popFor": "add"}
    pop["fingerprint"] = pop_fp(pop)
    return pop


def ex_bundle():
    return mk_bundle(ex_request())


def ex_binding():
    return {"version": "pq-gate/binding/1", "mode": "init", "chainId": "1", "factory": FACTORY,
            "factoryDeployerSalt": "0x" + gm.FACTORY_DEPLOYER_SALT.hex(), "logic": maddr(), "gate": GATE, "slot": 1,
            "initHash": mhex(32)}


def ex_state():
    return {"version": "pq-gate/state/1", "next": 42,
            "last": {"q": 41, "fingerprint": mhex(32), "kind": "action", "nonce": "7", "deadline": "1800000000"},
            "pending": None, "retired": False, "stopped": False}


def ex_keybook():
    key = mk_lms_key()
    return {"version": "pq-gate/keybook/1",
            "entries": [{"name": "Dogwood", "slot": 4, "lmsKey": key,
                         "keyFingerprint": "0x" + hashlib.sha256(bytes.fromhex(key[2:])).hexdigest(),
                         "how": "ceremony", "checkedWith": "video call, read aloud", "added": "2026-12-07T10:00:00Z"}]}


def ex_addressbook():
    return {"version": "pq-gate/addressbook/1", "entries": [{"address": TARGET, "label": "Example Timelock"}]}


def ex_handoff():
    return {"version": "pq-gate/handoff/1", "chainId": "1", "block": 26570444, "gate": GATE,
            "pattern": "T1-timelock-proposer",
            "protected": [{"address": TARGET, "label": "TimelockController"}],
            "rights": [{"target": "eip155:1:" + maddr(), "power": "upgrade"}],
            "acceptedHatch": {"delaySeconds": 2592000, "reason": "lock-out guard", "approvedBy": "Pat Example, lead"},
            "noHatchAccepted": None,
            "pendingOperations": [{"id": mhex(32), "decision": "cancel", "reason": "stale", "approvedBy": "Pat Example"}],
            "proxyAdmins": [{"proxy": maddr(), "proxyAdmin": maddr()}]}


def ex_log():
    base = {"version": "pq-gate/log/1", "time": "2026-12-07T10:00:00Z", "chainId": "1", "gate": GATE, "nonce": "7",
            "kind": "action", "fingerprint": mhex(32)}
    return [dict(base, entry="request", file="request.json"),
            dict(base, entry="sig", slot=2, lmsId=mhex(16), q=41, sigSha256=mhex(32)),
            dict(base, entry="leaf-reuse", slot=2, lmsId=mhex(16), q=41, otherFingerprint=mhex(32)),
            dict(base, entry="bundle", slots=[0, 2], file="bundle.json"),
            dict(base, entry="cancel", cancelsFingerprint=mhex(32)),
            dict(base, entry="key-status", slot=2, lmsId=mhex(16), state="live", by="Elm"),
            dict(base, entry="key-status", slot=2, lmsId=mhex(16), state="retired", by="Elm", nonce=None, kind=None,
                 fingerprint=None, evidence={"q": 50, "txHash": mhex(32), "blockNumber": 100, "blockHash": mhex(32),
                                             "sigSha256": mhex(32), "messageFingerprint": mhex(32)})]


def log_text(lines):
    return "".join(json.dumps(x) + "\n" for x in lines)


class Load(Base):
    def test_load_init_example_and_mutations(self):
        ex = ex_init()
        no_hatch = dict(ex, classical=ZERO, hatchDelay="0")
        self.assertEqual(gm.load(self.path(no_hatch), "init"), no_hatch)
        self.assertEqual(gm.load(self.path(dict(ex, hatchDelay="604800", dropDelay="259200", threshold=3)), "init")["threshold"], 3)
        self.check_kind("init", ex, {
            ("version",): ["pq-gate/init/2", 1], ("chainId",): BAD_DEC + ["0", str(1 << 256)],
            ("factory",): BAD_ADDR, ("salt",): BAD_H32, ("classical",): BAD_ADDR,
            ("threshold",): [0, 4, -1, "2", 2.0, True, None], ("dropDelay",): BAD_DEC + ["259199", str(1 << 32)],
            ("hatchDelay",): BAD_DEC + ["1", "604799", str(1 << 32)],
            ("lmsKeys",): [[], KEYS * 6, KEYS[0], None, [1]],
            ("lmsKeys", 2): [KEYS[0][:-2], KEYS[0] + "00", mk_lms_key(5), mk_lms_key(9), mk_lms_key(0x106),
                             "0x" + KEYS[0][2:10] + "00000004" + KEYS[0][18:], "0x" + KEYS[0][2:10] + "00000103" + KEYS[0][18:]],
            ("lmsKeys", 0): [KEYS[0].upper(), "0X" + KEYS[0][2:]],
            ("names",): [["Alder", "Birch"], ["Alder", "Birch", "Cedar", "Dogwood"], ["Alder", "Birch", 3], None, "Alder"]})
        self.refused(dict(ex, classical=ZERO), "init")          # hatch must be 0 when classical is zero
        self.assertEqual(gm.load(self.path(dict(ex, lmsKeys=[mk_lms_key() for _ in range(16)], names=["n"] * 16, threshold=16)), "init")["threshold"], 16)
        for t in (7, 8):
            self.assertEqual(gm.load(self.path(dict(ex, lmsKeys=[mk_lms_key(t) for _ in range(3)])), "init")["threshold"], 2)

    def test_load_calls_example_and_mutations(self):
        ex = ex_calls()
        self.assertEqual(gm.load(self.path(dict(ex, calls=[])), "calls")["calls"], [])
        self.assertEqual(len(gm.load(self.path(dict(ex, calls=ex["calls"][:1] * 16)), "calls")["calls"]), 16)
        self.check_kind("calls", ex, {
            ("version",): ["pq-gate/calls/2"], ("calls",): [ex["calls"][:1] * 17, None, {}],
            ("calls", 0, "target"): BAD_ADDR, ("calls", 0, "value"): ["1", 0] + BAD_DEC,
            ("calls", 0, "data"): ["0x123", "12", "0xAB", None, 1], ("calls", 0, "minGas"): BAD_DEC + [str(1 << 256)]})

    def test_load_request_example_and_mutations(self):
        ex = ex_request()
        self.assertEqual(gm.load(self.path(with_fp(dict(ex, nonce="0x7", deadline="0x6b49d200", chainId="0x1"))), "request")["nonce"], "0x7")
        self.assertEqual(len(gm.load(self.path(with_fp(dict(ex, calls=ex["calls"] * 16))), "request")["calls"]), 16)
        bare = {k: v for k, v in ex.items() if k not in ("fingerprint", "note", "op")}
        self.assertEqual(gm.load(self.path(bare), "request"), bare)
        pq = ex_pq_request()
        self.assertEqual(gm.load(self.path(pq), "request"), pq)
        self.assertEqual(gm.load(self.path(with_fp(ex_pq_request())), "request")["op"], 2)
        for extra in [{"calls": None, "classical": None}, {"classical": SAFE}]:
            self.assertEqual(gm.load(self.path(dict(pq, **extra)), "request")["op"], 2)
        for bad in [{"op": 3}, {"op": 0}, {"op": None}, {"op": "1"}, {"calls": []}, {"classical": "0x1"}]:
            self.refused(dict(pq, **bad), "request")
        no_op = dict(pq)
        del no_op["op"]
        self.refused(no_op, "request")
        self.check_kind("request", ex, {
            ("version",): ["pq-gate/request/0"], ("kind",): ["pop", "Action", None], ("chainId",): ["0", "-1", "", 1],
            ("gate",): BAD_ADDR, ("classical",): BAD_ADDR,
            ("nonce",): ["-1", "", "0x", str(1 << 64), 7, " 7"], ("deadline",): ["+1", str(1 << 64), None],
            ("calls",): [ex["calls"] * 17, None], ("calls", 0, "value"): ["-1", str(1 << 256)],
            ("calls", 0, "target"): BAD_ADDR, ("calls", 0, "data"): ["0x1", None], ("calls", 0, "minGas"): ["", 1],
            ("op",): [1], ("fingerprint",): [mhex(32)] + BAD_H32, ("note",): [1, None],
            ("calls", 0, "data"): ["0x12345679"], ("deadline",): ["1800000001"], ("classical",): [maddr()]},
            optional={("fingerprint",), ("note",), ("op",)})

    def test_load_request_message_dropped(self):
        base = ex_request()
        ex = dict(base, message="0x" + "ab" * 40)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            got = gm.load(self.path(ex), "request")
        self.assertNotIn("message", got)
        self.assertEqual(got, base)
        self.assertIn("WARNING: request carries a message field; ignored", err.getvalue())
        quiet = io.StringIO()
        with contextlib.redirect_stderr(quiet):
            gm.load(self.path(ex_request()), "request")
        self.assertEqual(quiet.getvalue(), "")

    def test_load_sig_example_and_mutations(self):
        ex = ex_sig()
        for h in (15, 20):
            self.assertEqual(gm.load(self.path(dict(ex, lmsSig=mk_lms_sig(41, h))), "sig")["slot"], 2)
        self.assertEqual(gm.load(self.path(dict(ex, kind="pq-only", slot=15)), "sig")["kind"], "pq-only")
        self.check_kind("sig", ex, {
            ("version",): ["pq-gate/sig/2"], ("kind",): ["pop", None], ("chainId",): ["0", 1], ("gate",): BAD_ADDR,
            ("nonce",): BAD_DEC + [str(1 << 64)], ("slot",): [-1, 16, "2", True], ("lmsId",): [mhex(15), mhex(17), None],
            ("q",): [-1, 1 << 32, "41", True], ("fingerprint",): BAD_H32,
            ("lmsSig",): [mk_lms_sig(41)[:-2], mk_lms_sig(41) + "00", "0x", None, mk_lms_sig(41).upper()]})

    def test_load_pop_example_and_mutations(self):
        ex = ex_pop()
        self.check_kind("pop", ex, {
            ("kind",): ["action", "pq-only"], ("popFor",): ["remove", None, 1], ("slot",): [16],
            ("lmsKey",): [KEYS[0], mk_lms_key(5), mhex(55)], ("lmsId",): [mhex(16)], ("q",): [-1]})
        self.refused(dict(ex, nonce="7"), "pop")
        self.refused(ex, "sig")
        self.refused(ex_sig(), "pop")

    def test_load_bundle_example_and_mutations(self):
        ex = ex_bundle()
        pq = mk_bundle(ex_pq_request())
        self.assertEqual(gm.load(self.path(pq), "bundle"), pq)
        phase2 = mk_bundle(ex_request(classical=ZERO), slots=(1,))
        self.assertEqual(gm.load(self.path(phase2), "bundle")["safeTx"], None)
        self.refused(dict(phase2, safeTx=ex["safeTx"]), "bundle")      # phase 2: no Safe transaction
        self.refused(dict(ex, safeTx=None), "bundle")                  # phase 1: Safe transaction required
        hexreq = copy.deepcopy(ex)
        hexreq["request"].update(chainId="0x1", nonce="0x7")
        self.assertEqual(gm.load(self.path(hexreq), "bundle"), hexreq)
        other_fp = mhex(32)
        self.check_kind("bundle", ex, {
            ("version",): ["pq-gate/bundle/2"], ("chainId",): ["2", "0"], ("gate",): [maddr()] + BAD_ADDR,
            ("kind",): ["pq-only", "pop"], ("fingerprint",): [mhex(32)] + BAD_H32,
            ("signatures",): [[], list(reversed(ex["signatures"])), ex["signatures"][:1] * 2, [ex_sig(0, fp=other_fp)],
                              [ex_sig(0, fp=ex["fingerprint"], nonce="8")], [ex_sig(0, fp=ex["fingerprint"], kind="pq-only")],
                              [dict(ex_sig(0, fp=ex["fingerprint"]), chainId="2")], [dict(ex_sig(0, fp=ex["fingerprint"]), gate=maddr())],
                              [ex_pop()], None],
            ("signatures", 0, "slot"): [1, 2, 3], ("signatures", 0, "q"): [40], ("signatures", 1, "lmsSig"): [mk_lms_sig(41)],
            ("gateCalldata",): ["0x1", mhex(100), ex["gateCalldata"] + "00", None],
            ("request", "deadline"): ["1800000001"], ("request", "classical"): [maddr()],
            ("request", "calls", 0, "data"): ["0x12345679"], ("request", "fingerprint"): [mhex(32)],
            ("request", "kind"): ["pq-only"], ("request", "chainId"): ["2"], ("request", "gate"): [maddr()],
            ("request", "nonce"): ["8"], ("request", "calls", 0, "value"): ["-1"],
            ("safeTx", "safe"): [maddr(), GATE], ("safeTx", "chainId"): ["2"], ("safeTx", "to"): [maddr()],
            ("safeTx", "value"): ["1"], ("safeTx", "data"): [mhex(100)], ("safeTx", "operation"): [1, "0"],
            ("safeTx", "safeTxGas"): ["1"], ("safeTx", "baseGas"): ["1"], ("safeTx", "gasPrice"): ["1"],
            ("safeTx", "gasToken"): [maddr()], ("safeTx", "refundReceiver"): [maddr()], ("safeTx", "nonce"): ["13", "-1"],
            ("safeTx", "safeTxHash"): [mhex(32)], ("safeTx", "safeVersion"): [1, None]},
            optional={("request", "fingerprint"), ("request", "note"), ("request", "op")})
        self.refused(dict(pq, safeTx=ex["safeTx"]), "bundle")
        op1 = copy.deepcopy(ex)       # operation 1 (delegatecall) refused even with a matching hash
        op1["safeTx"]["operation"] = 1
        op1["safeTx"]["safeTxHash"] = "0x" + gm.safe_tx_hash(1, int(SAFE, 16), op1["safeTx"]).hex()
        self.refused(op1, "bundle")
        lone = dict(ex, signatures=ex["signatures"][:1])              # calldata built from two signatures
        self.refused(lone, "bundle")
        # review 4: a Safe transaction whose Safe is the gate itself, everything else consistent
        self_safe = mk_bundle(ex_request(classical=GATE))
        self.assertEqual(self_safe["safeTx"]["safe"], GATE)
        self.refused(self_safe, "bundle")

    def test_load_binding_example_and_mutations(self):
        ex = ex_binding()
        existing = dict(ex, mode="existing", initHash=None)
        self.assertEqual(gm.load(self.path(existing), "binding"), existing)
        self.refused(dict(ex, initHash=None), "binding")
        self.refused(dict(existing, initHash=mhex(32)), "binding")
        self.check_kind("binding", ex, {
            ("mode",): ["bind", None], ("chainId",): ["0"], ("factory",): BAD_ADDR,
            ("factoryDeployerSalt",): [mhex(32), "0x" + gm.pad32("pq-gate/factory/v2").hex()] + BAD_H32,
            ("logic",): BAD_ADDR, ("gate",): BAD_ADDR, ("slot",): [16, -1, "1"], ("initHash",): BAD_H32[:-1]})

    def test_load_state_example_and_mutations(self):
        ex = ex_state()
        for last in [None, {"q": 0, "fingerprint": mhex(32), "kind": "pop", "nonce": None, "deadline": None},
                     {"q": 3, "fingerprint": mhex(32), "kind": "pq-only", "nonce": "1", "deadline": "2"}]:
            self.assertEqual(gm.load(self.path(dict(ex, last=last, pending=mhex(32), retired=True)), "state")["last"], last)
        for const in ("NaN", "Infinity", "-Infinity"):   # would read as null if the hook let it through
            self.refused(json.dumps(ex).replace('"pending": null', '"pending": ' + const), "state")
        self.check_kind("state", ex, {
            ("version",): ["pq-gate/state/2"], ("next",): [-1, 1 << 32, "42", True, None], ("last",): [[], "x"],
            ("last", "q"): [-1, 1 << 32], ("last", "fingerprint"): BAD_H32, ("last", "kind"): ["sign"],
            ("last", "nonce"): ["-1", 7], ("last", "deadline"): ["01", str(1 << 64)],
            ("pending",): BAD_H32[:-1], ("retired",): [0, "false", None], ("stopped",): [1, None]})

    def test_load_keybook_example_and_mutations(self):
        ex = ex_keybook()
        self.assertEqual(gm.load(self.path(dict(ex, entries=[])), "keybook")["entries"], [])
        self.check_kind("keybook", ex, {
            ("version",): ["pq-gate/keybook/0"], ("entries",): [None, {}], ("entries", 0, "name"): [1, "", None],
            ("entries", 0, "slot"): [16], ("entries", 0, "lmsKey"): [KEYS[0], mhex(56)],
            ("entries", 0, "keyFingerprint"): [mhex(32)], ("entries", 0, "how"): ["email"],
            ("entries", 0, "checkedWith"): [None, 3],
            ("entries", 0, "added"): ["2026-12-07T10:00:00", "2026-12-07 10:00:00Z", "2026-02-30T10:00:00Z",
                                      "2026-12-07T10:00:00+00:00", "2026-12-07", 0, "2026-12-07T25:00:00Z"]})
        self.assertEqual(gm.load(self.path(dict(ex, entries=[dict(ex["entries"][0], added="2026-12-07T10:00:00.123Z")])),
                                 "keybook")["version"], "pq-gate/keybook/1")

    def test_load_addressbook_example_and_mutations(self):
        self.check_kind("addressbook", ex_addressbook(), {
            ("version",): ["pq-gate/addressbook/2"], ("entries",): [None], ("entries", 0, "address"): BAD_ADDR,
            ("entries", 0, "label"): [None, 1]})

    def test_load_handoff_example_and_mutations(self):
        ex = ex_handoff()
        t2 = dict(ex, pattern="T2-proxyadmin-owner", acceptedHatch=None, pendingOperations=[], proxyAdmins=[],
                  noHatchAccepted={"reason": "two-step admin", "approvedBy": "Pat Example"})
        self.assertEqual(gm.load(self.path(t2), "handoff"), t2)
        self.assertEqual(gm.load(self.path(dict(ex, block=(1 << 64) - 1)), "handoff")["block"], (1 << 64) - 1)
        self.refused(dict(ex, block=1 << 64), "handoff")
        self.check_kind("handoff", ex, {
            ("version",): ["pq-gate/handoff/2"], ("chainId",): ["0", 1], ("block",): [-1, "1", None, True],
            ("gate",): BAD_ADDR, ("pattern",): ["T3-ownable", None], ("protected",): [None],
            ("protected", 0, "address"): BAD_ADDR, ("protected", 0, "label"): [None],
            ("rights",): [[], None], ("rights", 0, "target"): ["eip155:1:" + checksum(int(TARGET, 16)), "eip155:01:" + maddr(),
                                                                "eip155:1:" + maddr()[:-1], maddr(), "cosmos:1:" + maddr(), None],
            ("rights", 0, "power"): ["admin", "Upgrade", None],
            ("acceptedHatch",): ["yes", []], ("acceptedHatch", "delaySeconds"): [-1, "2592000", 1 << 32],
            ("acceptedHatch", "reason"): ["", None], ("acceptedHatch", "approvedBy"): ["", 1],
            ("noHatchAccepted",): [{"reason": "x"}, {"reason": "", "approvedBy": "y"}, "none"],
            ("pendingOperations",): [None], ("pendingOperations", 0, "id"): BAD_H32,
            ("pendingOperations", 0, "decision"): ["execute"], ("pendingOperations", 0, "reason"): [""],
            ("pendingOperations", 0, "approvedBy"): [None],
            ("proxyAdmins",): [None], ("proxyAdmins", 0, "proxy"): BAD_ADDR, ("proxyAdmins", 0, "proxyAdmin"): BAD_ADDR})

    def test_load_log_example_and_mutations(self):
        lines = ex_log()
        self.assertEqual(gm.load(self.path(log_text(lines)), "log"), {"entries": lines})
        self.assertEqual(gm.load(self.path(""), "log"), {"entries": []})
        top = dict(lines[6], evidence=dict(lines[6]["evidence"], blockNumber=(1 << 64) - 1))
        self.assertEqual(gm.load(self.path(log_text([top])), "log")["entries"][0], top)
        self.refused(log_text([dict(top, evidence=dict(top["evidence"], blockNumber=1 << 64))]), "log")
        mutated = []
        for i, line in enumerate(lines):
            for path in leaf_paths(line):
                if path == ("evidence",):
                    continue
                m = copy.deepcopy(line)
                del_path(m, path)
                mutated.append((i, m))
            for path in [()] + ([("evidence",)] if "evidence" in line else []):
                m = copy.deepcopy(line)
                self.get(m, path)["extraField"] = 1
                mutated.append((i, m))
        bad = {("version",): ["pq-gate/log/2"], ("time",): ["2026-12-07T10:00:00", 1], ("entry",): ["note", None],
               ("chainId",): ["0", 1], ("gate",): BAD_ADDR, ("nonce",): ["-1", None], ("kind",): ["pop", None],
               ("fingerprint",): BAD_H32}
        for i in range(len(lines)):
            for path, values in bad.items():
                for v in values:
                    if lines[i]["entry"] == "key-status" and v is None and path in [("nonce",), ("kind",), ("fingerprint",)]:
                        continue
                    mutated.append((i, dict(lines[i], **{path[0]: v})))
        per_entry = {0: {"file": [None, 1]}, 1: {"slot": [16], "lmsId": [mhex(15)], "q": [-1], "sigSha256": BAD_H32},
                     2: {"slot": [-1], "q": ["41"], "otherFingerprint": BAD_H32},
                     3: {"slots": [None, [16], ["0"]], "file": [None]}, 4: {"cancelsFingerprint": BAD_H32},
                     5: {"state": ["dead", None], "by": [None, 1], "evidence": [None]},
                     6: {"evidence": [{"q": 1}]}}
        for i, fields in per_entry.items():
            for f, values in fields.items():
                for v in values:
                    mutated.append((i, dict(lines[i], **{f: v})))
        ev = lines[6]["evidence"]
        for f, values in {"q": [-1], "txHash": BAD_H32, "blockNumber": [-1, "1"], "blockHash": BAD_H32,
                          "sigSha256": BAD_H32, "messageFingerprint": BAD_H32}.items():
            for v in values:
                mutated.append((6, dict(lines[6], evidence=dict(ev, **{f: v}))))
        for i, m in mutated:
            with self.subTest(line=i, value=m):
                self.refused(log_text(lines[:i] + [m] + lines[i + 1:]), "log")
        text = log_text(lines)
        for bad_text in [text[:-1], text + "\n", "\n" + text, text.replace("\n", "\n\n", 1), text + "{\"version\": ",
                         text.replace("\n", "\r\n")]:
            self.refused(bad_text, "log")

    def test_load_refuses_bad_eip55_checksum(self):
        # Review Focus 2: mixed case with a wrong checksum is refused, never lower-cased
        a = int(TARGET, 16) | 0xABCDEF0000  # make sure there are letters
        good = checksum(a)
        letters = [i for i, c in enumerate(good) if i > 1 and c.isalpha()]
        flipped = good[:letters[0]] + good[letters[0]].swapcase() + good[letters[0] + 1:]
        for _ in range(40):           # many checksummed addresses: hash nibbles of exactly 8 occur
            c = checksum(R.getrandbits(160))
            self.assertEqual(gm.load(self.path(dict(ex_addressbook(), entries=[{"address": c, "label": "x"}])),
                                     "addressbook")["entries"][0]["address"], c)
        for addr in ["0x%040x" % a, good]:
            ex = dict(ex_addressbook(), entries=[{"address": addr, "label": "x"}])
            self.assertEqual(gm.load(self.path(ex), "addressbook")["entries"][0]["address"], addr)
        for addr in [flipped, "0x" + ("%040x" % a).upper()]:
            self.refused(dict(ex_addressbook(), entries=[{"address": addr, "label": "x"}]), "addressbook")
            self.refused(dict(ex_init(), classical=addr), "init")
            self.refused(dict(ex_request(), gate=addr), "request")
            self.refused(dict(ex_calls(), calls=[{"target": addr, "value": "0", "data": "0x", "minGas": "1"}]), "calls")
            self.refused(dict(ex_handoff(), gate=addr), "handoff")

    def test_load_refuses_bad_json(self):
        good = json.dumps(ex_addressbook())
        for text in ['{"version": "pq-gate/addressbook/1", "version": "pq-gate/addressbook/1", "entries": []}',
                     '{"version": "pq-gate/addressbook/1", "entries": [{"address": "%s", "label": "a", "label": "b"}]}' % TARGET,
                     '{"version": "pq-gate/addressbook/1", "entries": [], "x": NaN}', good[:-1], "", "[]", "null",
                     "\ufeff" + good, good + " x", "[" * 100000]:
            with self.subTest(text=text[:60]):
                self.refused(text, "addressbook")
        p = self.path(good)
        with open(p, "wb") as f:
            f.write(b'{"version": "pq-gate/addressbook/1", "entries": [{"address": "%s", "label": "\xff"}]}' % TARGET.encode())
        with self.assertRaises(gm.GateError) as cm:
            gm.load(p, "addressbook")
        self.assertEqual(cm.exception.code, 1)
        with self.assertRaises(gm.GateError) as cm:
            gm.load(p + ".missing", "addressbook")
        self.assertEqual(cm.exception.code, 1)
        with self.assertRaises(gm.GateError) as cm:
            gm.load(self.path(good), "endpoints")
        self.assertEqual(cm.exception.code, 2)


class ReviewFixes(Base):
    def test_q_field_matches_signature(self):
        self.refused(dict(ex_sig(q=41), q=40), "sig")
        self.refused(dict(ex_pop(), q=1), "pop")
        good = ex_sig(q=41)
        self.assertEqual(gm.load(self.path(good), "sig")["q"], 41)

    def test_signature_shape(self):
        ok = [ex_sig(q=1023), ex_sig(q=1024, h=15), ex_sig(q=(1 << 15) - 1, h=15), ex_sig(q=(1 << 20) - 1, h=20)]
        for x in ok:
            self.assertEqual(gm.load(self.path(x), "sig"), x)
        bad = [dict(ex_sig(), lmsSig=mk_lms_sig(41, ots=4)),          # embedded otsType 4
               dict(ex_sig(), lmsSig=mk_lms_sig(41, lms_type=7)),     # H10 length, lmsType of H15
               dict(ex_sig(), lmsSig=mk_lms_sig(41, h=15, lms_type=8)),
               dict(ex_sig(), lmsSig=mk_lms_sig(41, lms_type=5)),
               ex_sig(q=1024), ex_sig(q=1 << 20, h=10), ex_sig(q=1 << 15, h=15), ex_sig(q=1 << 20, h=20)]
        for x in bad:
            with self.subTest(q=x["q"], sig=x["lmsSig"][:20]):
                self.refused(x, "sig")
        pop = ex_pop()                                                 # H15 key
        self.assertEqual(gm.load(self.path(pop), "pop"), pop)
        for sig in [mk_lms_sig(0, 10), mk_lms_sig(0, 20), mk_lms_sig(0, 15, ots=4), mk_lms_sig(0, 15, lms_type=6)]:
            with self.subTest(sig=sig[:20]):
                self.refused(dict(pop, lmsSig=sig), "pop")
        key10 = mk_lms_key(6)
        pop10 = dict(pop, lmsKey=key10, lmsId="0x" + key10[2 + 16:2 + 48], q=1 << 10, lmsSig=mk_lms_sig(1 << 10, 10))
        self.refused(pop10, "pop")
        # RV2-2: the gate's _install refuses a pop at q >= 2^h - RESERVED_LEAVES (ReservedLeaf); so does the tool
        for lms_type, h in ((6, 10), (7, 15)):
            key = mk_lms_key(lms_type)
            for q, ok in ((0, True), ((1 << h) - 33, True), ((1 << h) - 32, False), ((1 << h) - 1, False)):
                with self.subTest(h=h, q=q):
                    x = dict(pop, lmsKey=key, lmsId="0x" + key[2 + 16:2 + 48], q=q, lmsSig=mk_lms_sig(q, h))
                    x["fingerprint"] = pop_fp(x)
                    if ok:
                        self.assertEqual(gm.load(self.path(x), "pop"), x)
                    else:
                        with self.assertRaises(gm.GateError) as cm:
                            gm.load(self.path(x), "pop")
                        self.assertIn("ReservedLeaf", cm.exception.message)

    def test_duplicate_keys_refused(self):
        ex = ex_init()
        self.refused(dict(ex, lmsKeys=[KEYS[0], KEYS[1], KEYS[0]]), "init")
        same_id = KEYS[0][:2 + 48] + mhex(32)[2:]                       # same identifier I, another root
        self.refused(dict(ex, lmsKeys=[KEYS[0], KEYS[1], same_id]), "init")
        kb = ex_keybook()
        e = kb["entries"][0]
        key2 = mk_lms_key()
        other = dict(e, slot=5, lmsKey=key2, keyFingerprint="0x" + hashlib.sha256(bytes.fromhex(key2[2:])).hexdigest())
        self.assertEqual(len(gm.load(self.path(dict(kb, entries=[e, other])), "keybook")["entries"]), 2)
        self.refused(dict(kb, entries=[e, dict(other, slot=e["slot"])]), "keybook")
        self.refused(dict(kb, entries=[e, dict(e, slot=5)]), "keybook")

    def test_text_fields_refuse_control_characters(self):
        cases = [("request", ex_request(), ("note",)), ("init", ex_init(), ("names", 0)),
                 ("addressbook", ex_addressbook(), ("entries", 0, "label")),
                 ("handoff", ex_handoff(), ("acceptedHatch", "reason")),
                 ("keybook", ex_keybook(), ("entries", 0, "checkedWith"))]
        for kind, ex, path in cases:
            for bad in ["a\ud800b", "\udfff", "a\x00", "\x07", "line\nbreak", "tab\t", "\x1f", "\x7f", "\x80", "\x85", "\x9f"]:
                m = copy.deepcopy(ex)
                set_path(m, path, bad)
                with self.subTest(kind=kind, bad=bad):
                    self.refused(m, kind)
            for fine in ["\u202e reversed", "zero\u200bwidth", "caf\u00e9", "\u00a0", "\U0001f600"]:
                m = copy.deepcopy(ex)
                set_path(m, path, fine)
                with self.subTest(kind=kind, fine=fine):
                    self.assertEqual(gm.load(self.path(m), kind), m)
        line = dict(ex_log()[0], file="a\u0007")
        self.refused(log_text([line]), "log")

    def test_file_size_limit(self):
        limit = 1 << 20
        ex = ex_request()
        ex["note"] = ""
        base = len(json.dumps(ex).encode())
        ex["note"] = "n" * (limit - base)
        self.assertEqual(len(json.dumps(ex).encode()), limit)
        self.assertEqual(gm.load(self.path(ex), "request")["note"], ex["note"])
        ex["note"] += "n"
        self.refused(ex, "request")
        # the append-only log is limited per line, not as a whole
        lines = ex_log()[:1] * (limit // len(log_text(ex_log()[:1])) + 10)
        self.assertGreater(len(log_text(lines)), limit)
        self.assertEqual(len(gm.load(self.path(log_text(lines)), "log")["entries"]), len(lines))
        self.refused(log_text([dict(ex_log()[0], file="f" * limit)]), "log")

    def test_error_texts_cut(self):
        long = "z" * 500
        for text in [json.dumps(dict(ex_addressbook(), **{long: 1})),
                     '{"%s": 1, "%s": 2}' % (long, long),
                     json.dumps(dict(ex_request(), nonce=long)),
                     json.dumps(dict(ex_addressbook(), entries=[{"address": "0x" + long, "label": "x"}])),
                     json.dumps(dict(ex_handoff(), rights=[{"target": long, "power": "upgrade"}]))]:
            kind = "request" if '"pq-gate/request/1"' in text else "handoff" if "handoff" in text else "addressbook"
            with self.subTest(text=text[:40]), self.assertRaises(gm.GateError) as cm:
                gm.load(self.path(text), kind)
            self.assertNotIn("z" * 81, cm.exception.message)
        log = log_text([dict(ex_log()[0], **{long: 1})])
        with self.assertRaises(gm.GateError) as cm:
            gm.load(self.path(log), "log")
        self.assertNotIn("z" * 81, cm.exception.message)


class ReviewIsolated(Base):
    """Each case breaks exactly one bundle or loader rule while every recomputed field stays consistent."""

    def rehash(self, b):
        tx = b["safeTx"]
        tx["safeTxHash"] = "0x" + gm.safe_tx_hash(n256(tx["chainId"]), int(tx["safe"], 16), tx).hex()
        return b

    def test_bundle_rules_one_at_a_time(self):
        ex = ex_bundle()
        for f, v in [("nonce", "8"), ("kind", "pq-only"), ("chainId", "2"), ("gate", maddr()), ("fingerprint", mhex(32))]:
            m = copy.deepcopy(ex)
            m["signatures"][0][f] = v
            with self.subTest(field=f):
                self.refused(m, "bundle")
        pq = mk_bundle(ex_pq_request())
        m = copy.deepcopy(pq)                         # bundle and every signature on chain 2, request on chain 1
        m["chainId"] = "2"
        for x in m["signatures"]:
            x["chainId"] = "2"
        self.refused(m, "bundle")
        m = copy.deepcopy(pq)                         # bundle fingerprint and every signature's agree, but not the message
        fp = mhex(32)
        m["fingerprint"] = fp
        for x in m["signatures"]:
            x["fingerprint"] = fp
        self.refused(m, "bundle")
        for slots in [(2, 0), (2, 2)]:
            with self.subTest(slots=slots):
                self.refused(mk_bundle(ex_pq_request(), slots=slots), "bundle")
        for f, v in [("safe", maddr()), ("to", maddr()), ("gasToken", maddr()), ("refundReceiver", maddr()),
                     ("chainId", "2"), ("data", mhex(10))]:
            m = copy.deepcopy(ex)
            m["safeTx"][f] = v
            with self.subTest(safeTx=f):
                self.refused(self.rehash(m), "bundle")
        self.assertEqual(gm.load(self.path(self.rehash(copy.deepcopy(ex))), "bundle"), ex)

    def test_request_chain_id_zero_without_fingerprint(self):
        req = ex_request()
        del req["fingerprint"]
        self.refused(dict(req, chainId="0"), "request")
        self.refused(dict(req, chainId="0x0"), "request")

    def test_q_high_byte_inside_signature(self):
        sig = ex_sig(q=41)
        raw = bytearray(bytes.fromhex(sig["lmsSig"][2:]))
        raw[0] = 1                                    # q inside the signature is 2^24 + 41
        self.refused(dict(sig, lmsSig="0x" + raw.hex()), "sig")

    def test_u32_and_line_boundaries(self):
        st = ex_state()
        self.assertEqual(gm.load(self.path(dict(st, next=(1 << 32) - 1)), "state")["next"], (1 << 32) - 1)
        line = dict(ex_log()[0], file="")
        pad = (1 << 20) - len(json.dumps(line))
        exact = dict(line, file="f" * pad)
        self.assertEqual(len(json.dumps(exact).encode()), 1 << 20)
        self.assertEqual(gm.load(self.path(log_text([exact])), "log")["entries"][0], exact)


class Retest(Base):
    def test_pop_fingerprint_is_pop_message_hash(self):
        pop = ex_pop()
        self.assertEqual(gm.load(self.path(pop), "pop"), pop)
        for f, v in [("fingerprint", "0x" + "00" * 32), ("fingerprint", mhex(32)), ("slot", 4), ("chainId", "2"),
                     ("gate", maddr())]:
            with self.subTest(field=f):
                self.refused(dict(pop, **{f: v}), "pop")

    def test_keybook_refuses_shared_identifier(self):
        kb = ex_keybook()
        e = kb["entries"][0]
        twin = e["lmsKey"][:2 + 48] + mhex(32)[2:]                  # same lmsType, otsType and I, another root
        other = dict(e, slot=5, lmsKey=twin, keyFingerprint="0x" + hashlib.sha256(bytes.fromhex(twin[2:])).hexdigest())
        self.refused(dict(kb, entries=[e, other]), "keybook")

    def test_bundle_refuses_shared_lms_id(self):
        req = ex_pq_request()
        b = mk_bundle(req)
        self.assertEqual(gm.load(self.path(b), "bundle"), b)
        b["signatures"][1]["lmsId"] = b["signatures"][0]["lmsId"]
        self.refused(b, "bundle")


class FakeReply:
    def __init__(self, body):
        self.body = body

    def read(self, n=-1):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class Rpc(unittest.TestCase):
    def setUp(self):
        self.real = gm._OPENER.open   # rpc's only transport (GV-10: no proxy, no redirects)
        self.seen = []

    def tearDown(self):
        gm._OPENER.open = self.real

    def fake(self, body):
        def urlopen(req, timeout=None):
            self.seen.append((req.full_url, json.loads(req.data), timeout))
            return FakeReply(body)
        gm._OPENER.open = urlopen

    def no_connection(self, *a, **k):
        raise AssertionError("rpc opened a connection")

    def test_rpc_refuses_write_methods(self):
        gm._OPENER.open = self.no_connection
        for method in ["eth_sendRawTransaction", "eth_sendTransaction", "eth_sign", "personal_sign",
                       "eth_signTransaction", "debug_traceCall", "ETH_CALL", "eth_call ", ""]:
            with self.subTest(method=method), self.assertRaises(gm.GateError) as cm:
                gm.rpc("http://127.0.0.1:1", method, [])
            self.assertEqual(cm.exception.code, 2)

    def test_rpc_refuses_non_http_url(self):
        gm._OPENER.open = self.no_connection
        for url in ["file:///etc/passwd", "ftp://127.0.0.1/", "127.0.0.1:8545", ""]:
            with self.subTest(url=url), self.assertRaises(gm.GateError) as cm:
                gm.rpc(url, "eth_chainId", [])
            self.assertEqual(cm.exception.code, 2)

    def test_rpc_read_methods_use_recorded_fake(self):
        for method in ["eth_chainId", "eth_blockNumber", "eth_getBlockByNumber", "eth_call", "eth_getCode", "eth_getLogs",
                       "eth_getTransactionReceipt", "eth_getTransactionByHash"]:
            self.fake(b'{"jsonrpc": "2.0", "id": 1, "result": "0x7a69"}')
            self.assertEqual(gm.rpc("https://rpc.example.test/x", method, ["latest", False]), "0x7a69")
            url, body, timeout = self.seen[-1]
            self.assertEqual(url, "https://rpc.example.test/x")
            self.assertEqual(body, {"jsonrpc": "2.0", "id": 1, "method": method, "params": ["latest", False]})
            self.assertTrue(timeout)

    def test_rpc_bad_replies_are_chain_errors(self):
        for body in [b'{"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": "x"}}',
                     b'{"jsonrpc": "2.0", "id": 2, "result": "0x1"}', b'{"jsonrpc": "2.0", "id": 1}', b"[]", b"not json"]:
            self.fake(body)
            with self.subTest(body=body), self.assertRaises(gm.GateError) as cm:
                gm.rpc("http://127.0.0.1:8545", "eth_blockNumber", [])
            self.assertEqual(cm.exception.code, 4)

        def down(req, timeout=None):
            raise OSError("connection refused")
        gm._OPENER.open = down
        with self.assertRaises(gm.GateError) as cm:
            gm.rpc("http://127.0.0.1:8545?key=SECRET", "eth_blockNumber", [])
        self.assertEqual(cm.exception.code, 4)
        self.assertNotIn("SECRET", cm.exception.message)


class Import(unittest.TestCase):
    def test_signer_folder_first_on_path(self):
        here = os.path.dirname(os.path.abspath(gm.__file__))
        self.assertIn(os.path.join(here, "..", "signer"), sys.path)
        import keccak
        self.assertEqual(os.path.realpath(os.path.dirname(keccak.__file__)),
                         os.path.realpath(os.path.join(here, "..", "signer")))


if __name__ == "__main__":
    unittest.main()
