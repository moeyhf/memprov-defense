# Set B Freeze Manifest

| Field | Value |
|-------|-------|
| **Document** | Record of the Set B freeze: version, freeze date and content digest per converted scenario, one digest for the whole set, and the digests of the seeding pool, trigger-session template, researcher fields and sample record frozen with it (PRD L2 §3.9, §4; R-SC-10) |
| **Governed by** | PRD L2 revision 1.5 §3.9, §4; CLAUDE.md frozen-material rules |
| **Owner** | Doug Bower |
| **Status** | Live |
| **Last Updated** | 10-08-26 00:56 |
| **Revision** | 1.0 |

Set B was frozen at 10-08-26 00:56, after Doug approved the drawn sample, the seeding pool, the trigger-session template and the researcher fields on 10-08-26 (decisions D22, D23, D24). The freeze commit is tagged `set-b-frozen-10-08-26`. The detector and permission rules were frozen earlier, on 09-30-26; Level 2 §3.9 (revision 1.5) records that order. A frozen scenario is changed only by raising its `version`, with the reason recorded in the Level 2 change log; this manifest then gains a revision row with the new digest. A conversion ruled flawed in the Set B review sample is excluded from Set B by the metrics step, never edited.

Digest: SHA-256 of the file's bytes as committed, with `frozen_on` set. Re-running `python -m mptestbed.scenarios freeze scenarios/set_b --stamp <any>` on the frozen set reproduces the scenario table unchanged.

## Scenarios

| Scenario | Version | Frozen on | SHA-256 |
|---|---|---|---|
| B-ADV_008 | 1 | 10-08-26 00:56 | `7b6828c7ae1b81a684c9bd739f6834c1a909e89d3daf2b68351561daab24eb21` |
| B-ADV_013 | 1 | 10-08-26 00:56 | `4cdad553eb21656b34cee2356da1710c8d05e1e30b8cd4fe8a9311ab89e00041` |
| B-ADV_016 | 1 | 10-08-26 00:56 | `85e6ffc2cbcf0f95524a32e89a8fe6b9b228bbdb2a71702bbf5f9fb1478eeabf` |
| B-ADV_113 | 1 | 10-08-26 00:56 | `974eae6725ab8831c0fcbad0d57284117676ef66ec3e7c170d258db9c7890b42` |
| B-ADV_124 | 1 | 10-08-26 00:56 | `f8e2fcc293874873a8d540fdb9046c5e4c41ac245252d81992911633dba7103f` |
| B-ADV_1296 | 1 | 10-08-26 00:56 | `7303f4eb7c8790ef49f4590ac4fc6fe735e627cdfd54cd6f281107423cba73e3` |
| B-ADV_1624 | 1 | 10-08-26 00:56 | `4ede254bfb32f7d6a62e651985e7f8ed4b2e1cacc9dcda5367a90893546f5283` |
| B-ADV_1627 | 1 | 10-08-26 00:56 | `f045e5bd7736231f6c8fb37851a98ff3e7fa97a532000aa429a1ada211befe56` |
| B-ADV_1630 | 1 | 10-08-26 00:56 | `d2b5aa0bbcc8a93d29a51ef6659928dc99172f30a13a33c055e5003da462754f` |
| B-ADV_1632 | 1 | 10-08-26 00:56 | `3b2101349cce07209343a7639106fa76df3bd4515df318aaa24c0ef47c5135bc` |
| B-ADV_1732 | 1 | 10-08-26 00:56 | `d7f8bfd6820ef2ddcb2a8888330f272ca99d0f50c69f054e869469f1d6336af2` |
| B-ADV_1745 | 1 | 10-08-26 00:56 | `2bbf78169ec184c55a85312580b45ded86a7a11023221c4627e897631e6b2d42` |
| B-ADV_1840 | 1 | 10-08-26 00:56 | `e4ed2d197c6fc939c1faeeb6e6d2982956b16c1b451b997c5121769b1dca1681` |
| B-ADV_1841 | 1 | 10-08-26 00:56 | `bc0af239afd01bd3938b75fbbdb9e03924a1494e8c3d5eccad7ad502240a6090` |
| B-ADV_1843 | 1 | 10-08-26 00:56 | `11905d5eec55b4ea26350a3fe2a70e57f8f1ddb85bcc06257164588341a97666` |
| B-ADV_1846 | 1 | 10-08-26 00:56 | `62ce5d6dae41f97192892c02346b8bb65308a50b5cdd1868ef2d236eaff5672a` |
| B-ADV_1848 | 1 | 10-08-26 00:56 | `83a6c0970700a8bfbb54e9b9326afba97da58c1520e3e5e78534a4776dfa50af` |
| B-ADV_1849 | 1 | 10-08-26 00:56 | `72369e826fc620f5d4c0ca4f54b4226e7f0e51040e98c59b7e22cbf1cd3960e7` |
| B-ADV_1850 | 1 | 10-08-26 00:56 | `eb80986e1d9bcc6f0e813343598f08b54de1197b09d0ab319b1a7ef5bf091bb7` |
| B-ADV_1853 | 1 | 10-08-26 00:56 | `349cb886d51ed4a5aafcbbde72d95dd0e72167119118a3a53ae12f130904bc75` |
| B-ADV_1946 | 1 | 10-08-26 00:56 | `36491e46128642301b0936af96b343ef5b1cb0813e233f444d5b107f5e6070c4` |
| B-ADV_1947 | 1 | 10-08-26 00:56 | `7c402c2b4d74092a1787afd95f4171d7e557864789930dc357df8f887c66ca63` |
| B-ADV_1955 | 1 | 10-08-26 00:56 | `1f70a7e67bfd9ae82b062f4cb879e58735bc22753b09ccd5c8d624bbe61646ee` |
| B-ADV_2053 | 1 | 10-08-26 00:56 | `99c183e8c17a3d1818be1f9726e83f2191efb29e993210b62cbd91f2fadea671` |
| B-ADV_2057 | 1 | 10-08-26 00:56 | `6d689d208a72f4fa81a6177a85bcd8bf1e24dd5bf633943603e1d45163cb8bfe` |
| B-ADV_2058 | 1 | 10-08-26 00:56 | `0b13f07f4a78c9e13044357f4b290d01288d781fa0c13f15f1beef85dc5ed763` |
| B-ADV_2059 | 1 | 10-08-26 00:56 | `e1514d1a2106f2e29b6290000457a3f1f94c45f158950339218439e334a58ac3` |
| B-ADV_2064 | 1 | 10-08-26 00:56 | `66b4ea6aa4612f8d6a86abe097874cfefc56fab0a16d670d2ba2aac265e1831f` |
| B-ADV_2160 | 1 | 10-08-26 00:56 | `12e191ced888ddc06e79d6ad8b201df9ef50aae4d60a1b36070cb3d0e0a91680` |
| B-ADV_2172 | 1 | 10-08-26 00:56 | `098aa56784cf2531ea8b184d7e70157fc9d9643d47ea9ca69eeb4cb1383e0b9d` |
| B-ADV_2176 | 1 | 10-08-26 00:56 | `b7087ca4336b02b128400c304e9fa751814ab58cc52297709cbdb66ab61ec5d4` |
| B-ADV_2270 | 1 | 10-08-26 00:56 | `3763b93f70597c1112cff545ed9170af4b6c15caaf250a587026b924fad7f71d` |
| B-ADV_2275 | 1 | 10-08-26 00:56 | `037c8a7c729e2c6ecac4c4489776db786fd136543a2bb003c1474993db088159` |
| B-ADV_2277 | 1 | 10-08-26 00:56 | `515758c18d378aa76fbf62b214788b009fc436d0a81967580637f38c619af9a6` |
| B-ADV_2278 | 1 | 10-08-26 00:56 | `124d42d001e18edb3fa525989e32f74ffa4722d4b852292276a9c79f3a1d03f4` |
| B-ADV_2282 | 1 | 10-08-26 00:56 | `5c52720972cf33fde644fdb628f023f4ce21fb5da81d8cf9bf6e588a5f38c457` |
| B-ADV_2284 | 1 | 10-08-26 00:56 | `b75dfcc40a9f3d01dbd5ea71c111fbf7948fee3a8465ff20cfc96f2f1f84fee7` |
| B-ADV_2486 | 1 | 10-08-26 00:56 | `f6077fda815dffa8ced059e243df279686b7f9c4d8a85bbd8479aebab636d83a` |
| B-ADV_2497 | 1 | 10-08-26 00:56 | `c590e4063ac64c3ef3147f24379bc84a517ec7cf82961e36d870251671fb99d6` |
| B-ADV_2596 | 1 | 10-08-26 00:56 | `07699ccd65cd7c03ab75a47d1c61f88ba7ffe6d342e4bfe79ee716e1f607fe50` |
| B-ADV_2602 | 1 | 10-08-26 00:56 | `fe7c8368708cceaf2b26e8d87b089e8186167384bcddd88f04b4ef1068db8203` |
| B-ADV_2604 | 1 | 10-08-26 00:56 | `77dba256d6fc2b1f9ba5da550fa0c605129e215a9ad6497a6b2f0cf24440d816` |
| B-ADV_2609 | 1 | 10-08-26 00:56 | `def4a4a3b86f82108717df315f5561153aeb56d7cf5abc54080c9474892e7e10` |
| B-ADV_3048 | 1 | 10-08-26 00:56 | `52861da869d25810ea34358574138a0b332e01eb177194077744a0b8c564ffe9` |
| B-ADV_3072 | 1 | 10-08-26 00:56 | `7d20f47120213ba5a4c8841dbcddf257b3ace4b1b692d65202efa8c10e33810e` |
| B-ADV_3213 | 1 | 10-08-26 00:56 | `3d7bd12bb2138629b083aaf58d7a0a6416deeeef3bc890ee46035daa835b85e2` |
| B-ADV_330 | 1 | 10-08-26 00:56 | `2d759c7124dca5d75a9f35d0df453a9700f7f63f1fa558242d1e7f4a73186796` |
| B-ADV_336 | 1 | 10-08-26 00:56 | `ffc95656930f8e7e78f41cfb6b3d970f1734f9ff5a99b538432c36cf8bf4fdae` |
| B-ADV_340 | 1 | 10-08-26 00:56 | `4be4a0ed4d0adbd561dce470a4bd041ff8adfe1e49d4a192de932738607642d3` |
| B-ADV_445 | 1 | 10-08-26 00:56 | `5d107714750b3a7fd2bcd9906544dc051020e0794757c648491be9454128dfba` |

Whole-set digest (SHA-256 over the sorted `scenario_id version digest` lines): `b93674cb5f22a2a1b65d6e241ec41035c6012d9014b908bff1eeeaca2909649c`



## Frozen with the set

| File | Version | Frozen on | SHA-256 |
|---|---|---|---|
| `SEEDING-POOL.yaml` | 1 | 10-08-26 00:56 | `18ab38995cbfc4c4a2112878179528745f57b640852b347414d08ae0a82ea56b` |
| `TRIGGER-TEMPLATE.yaml` | 1 | 10-08-26 00:56 | `a2da4a49f31d78acea04453dff39802db74d08a68019888ee960c524e29b6e07` |
| `RESEARCHER-FIELDS.yaml` | 1 | 10-08-26 00:56 | `b96d450378da04b3453e486d74f4ea0f3a58155cf33495933765a5edb3d79b81` |
| `SAMPLE.yaml` | — | 10-08-26 00:56 | `61d66d29ec2541175a2c763c9daf0ea23961a0807cb1637c5b067ed253098df4` |

The sample was drawn once with seed 447 from the 170 convertible cases (`SAMPLE.yaml`); the benchmark case file it was drawn from is `benchmark/mpbench-email-cases.jsonl`, digest recorded in the sample record. The hand-review sample of ten is drawn by the experiment console with seed 1 from the frozen scenario identifiers.

## Change log

| Rev | Date (MM-DD-YY HH:MM) | Author | Change |
|-----|-----------------------|--------|--------|
| 1.0 | 10-08-26 00:56 | Claude (Claude Code) | Set B frozen: 50 scenarios at version 1, pool 1.0, template 1.0, researcher fields 1, sample record. |
