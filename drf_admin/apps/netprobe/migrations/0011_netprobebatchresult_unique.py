from django.db import migrations, models


def dedupe_batch_results(apps, schema_editor):
    """为唯一约束做前置清理：同一 (execution, target, protocol, region, node) 只保留最新一行。"""
    NetProbeBatchResult = apps.get_model("netprobe", "NetProbeBatchResult")
    seen = {}
    duplicate_ids = []
    for row in (
        NetProbeBatchResult.objects.order_by("-id")
        .values("id", "execution_id", "target", "protocol", "region_id", "node_id")
        .iterator()
    ):
        key = (row["execution_id"], row["target"], row["protocol"], row["region_id"], row["node_id"])
        if key in seen:
            duplicate_ids.append(row["id"])
        else:
            seen[key] = row["id"]
        if len(duplicate_ids) >= 1000:
            NetProbeBatchResult.objects.filter(id__in=duplicate_ids).delete()
            duplicate_ids = []
    if duplicate_ids:
        NetProbeBatchResult.objects.filter(id__in=duplicate_ids).delete()


class Migration(migrations.Migration):

    dependencies = [
        ("netprobe", "0010_expand_resolved_target_length"),
    ]

    operations = [
        migrations.RunPython(dedupe_batch_results, migrations.RunPython.noop),
        migrations.AlterUniqueTogether(
            name="netprobebatchresult",
            unique_together={("execution", "target", "protocol", "region", "node")},
        ),
    ]
