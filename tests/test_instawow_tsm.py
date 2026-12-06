import tempfile
import unittest
from pathlib import Path

import click
import instawow.config
import instawow.ctx.config
from instawow.wow_installations import Flavour

import instawow_tsm


class InstawowCompatTest(unittest.TestCase):
    def test_plugin_hooks_and_config_apis(self):
        commands = instawow_tsm.instawow_add_commands()
        self.assertEqual(len(commands), 1)
        tsm_group = commands[0]
        self.assertIsInstance(tsm_group, click.Group)
        self.assertEqual(
            set(tsm_group.commands), {"configure", "update", "run"}
        )

        resolvers = instawow_tsm.instawow_add_resolvers()
        self.assertEqual(resolvers, (instawow_tsm.TSMResolver,))
        resolver = resolvers[0]()
        self.assertEqual(resolver.metadata.id, "tsm")

        with tempfile.TemporaryDirectory() as td:
            addon_dir = Path(td) / "AddOns"
            addon_dir.mkdir()
            gc = instawow.config.GlobalConfig.from_values()
            pc = instawow.config.ProfileConfig(
                global_config=gc,
                profile="test",
                addon_dir=addon_dir,
                flavour_override=Flavour.Mainline,
            )
            token = instawow.ctx.config.config.set(lambda: pc)
            try:
                self.assertEqual(
                    instawow.ctx.config.config().addon_dir, addon_dir
                )
                self.assertTrue(
                    instawow_tsm.get_tsm_config_path().name
                    == "credentials.json"
                )
            finally:
                instawow.ctx.config.config.reset(token)


class AppDataFileTest(unittest.TestCase):
    def _make_addon_dir(self, root: Path) -> Path:
        apphelper = root / "TradeSkillMaster_AppHelper"
        apphelper.mkdir(parents=True)
        (apphelper / "TradeSkillMaster_AppHelper.lua").write_text("")
        return root

    def test_roundtrip_atomic_save_and_staleness(self):
        with tempfile.TemporaryDirectory() as td:
            addon_dir = self._make_addon_dir(Path(td))
            appdata = instawow_tsm.AppDataFile.load(addon_dir)
            appdata.set("AUCTIONDB_COMMODITY_DATA", "EU", "{a=1}", 1000)
            appdata.set_app_info(
                {
                    "message": {"id": 1, "msg": 'hi "there"'},
                    "news": [
                        {
                            "title": "News",
                            "content": "Body",
                            "timestamp": 42,
                            "link": "https://example.com",
                        }
                    ],
                },
                2000,
            )
            appdata.save()

            apphelper = addon_dir / "TradeSkillMaster_AppHelper"
            self.assertEqual(
                sorted(p.name for p in apphelper.iterdir()),
                ["AppData.lua", "TradeSkillMaster_AppHelper.lua"],
            )

            reloaded = instawow_tsm.AppDataFile.load(addon_dir)
            self.assertEqual(
                reloaded.entries[("AUCTIONDB_COMMODITY_DATA", "EU")],
                ("{a=1}", 1000),
            )
            self.assertFalse(
                reloaded.is_stale("AUCTIONDB_COMMODITY_DATA", "EU", 1000)
            )
            self.assertTrue(
                reloaded.is_stale("AUCTIONDB_COMMODITY_DATA", "EU", 1001)
            )
            self.assertIn(("APP_INFO", "Global"), reloaded.entries)

    def test_prune_preserves_global_and_unknown_lines(self):
        with tempfile.TemporaryDirectory() as td:
            addon_dir = self._make_addon_dir(Path(td))
            path = addon_dir / "TradeSkillMaster_AppHelper" / "AppData.lua"
            unknown_line = (
                'for _,r in ipairs({"A","B"}) do '
                'select(2, ...).LoadData("T",r,[[return {}]]) end --<T,A|B,1>'
            )
            path.write_text(
                f"{unknown_line}\r\n"
                'select(2, ...).LoadData("AUCTIONDB_NON_COMMODITY_DATA",'
                '"KeepRealm",[[return {}]])'
                " --<AUCTIONDB_NON_COMMODITY_DATA,KeepRealm,100>\r\n"
                'select(2, ...).LoadData("AUCTIONDB_NON_COMMODITY_DATA",'
                '"OldRealm",[[return {}]])'
                " --<AUCTIONDB_NON_COMMODITY_DATA,OldRealm,100>\r\n"
                'select(2, ...).LoadData("GROUP_IMPORTS","Global",'
                "[[return {}]]) --<GROUP_IMPORTS,Global,100>\r\n"
            )

            appdata = instawow_tsm.AppDataFile.load(addon_dir)
            removed = appdata.prune({"KeepRealm"})
            self.assertEqual(
                removed, [("AUCTIONDB_NON_COMMODITY_DATA", "OldRealm")]
            )
            appdata.save()

            reloaded = instawow_tsm.AppDataFile.load(addon_dir)
            self.assertEqual(
                set(reloaded.entries),
                {
                    ("AUCTIONDB_NON_COMMODITY_DATA", "KeepRealm"),
                    ("GROUP_IMPORTS", "Global"),
                },
            )
            self.assertEqual(reloaded.preserved_lines, [unknown_line])


if __name__ == "__main__":
    unittest.main()
