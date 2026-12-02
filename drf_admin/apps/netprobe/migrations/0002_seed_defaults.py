from django.db import migrations


REGIONS = [
    ("global", "全局", 0, 105.0, 35.0),
    ("north", "华北", 10, 116.40, 39.90),
    ("east", "华东", 20, 121.47, 31.23),
    ("south", "华南", 30, 113.27, 23.13),
    ("central", "华中", 40, 114.31, 30.52),
    ("southwest", "西南", 50, 104.07, 30.67),
    ("northwest", "西北", 60, 103.84, 36.06),
    ("northeast", "东北", 70, 123.43, 41.80),
]


def seed_regions_and_node(apps, schema_editor):
    Region = apps.get_model("netprobe", "NetProbeRegion")
    Node = apps.get_model("netprobe", "NetProbeNode")
    region_map = {}
    for code, name, display_order, lng, lat in REGIONS:
        region, _ = Region.objects.get_or_create(
            code=code,
            defaults={
                "name": name,
                "display_order": display_order,
                "is_active": True,
                "map_lng": lng,
                "map_lat": lat,
            },
        )
        region_map[code] = region

    Node.objects.get_or_create(
        code="default-node",
        defaults={
            "region": region_map.get("global"),
            "name": "默认拨测节点",
            "queue_name": "netprobe_default",
            "host": "default-worker",
            "status": "offline",
            "capabilities_text": '["http","ping","dns"]',
            "is_default": True,
        },
    )


def reverse_seed_regions_and_node(apps, schema_editor):
    Region = apps.get_model("netprobe", "NetProbeRegion")
    Node = apps.get_model("netprobe", "NetProbeNode")
    Node.objects.filter(code="default-node").delete()
    Region.objects.filter(code__in=[item[0] for item in REGIONS]).delete()


class Migration(migrations.Migration):

    dependencies = [
        ("netprobe", "0001_initial"),
    ]

    operations = [
        migrations.RunPython(seed_regions_and_node, reverse_seed_regions_and_node),
    ]
