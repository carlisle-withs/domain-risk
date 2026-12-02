from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("netprobe", "0008_netprobebatchtask_region_codes_text"),
    ]

    operations = [
        migrations.AddField(
            model_name="netprobebatchexecution",
            name="cancelled_at",
            field=models.DateTimeField(blank=True, null=True, verbose_name="停止时间"),
        ),
        migrations.AddField(
            model_name="netprobebatchexecution",
            name="stop_requested_at",
            field=models.DateTimeField(blank=True, null=True, verbose_name="停止请求时间"),
        ),
        migrations.AddField(
            model_name="netprobebatchexecution",
            name="worker_task_id",
            field=models.CharField(blank=True, default="", max_length=64, verbose_name="执行任务 ID"),
        ),
    ]
