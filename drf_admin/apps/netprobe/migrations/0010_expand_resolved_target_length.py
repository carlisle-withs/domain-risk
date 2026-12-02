from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("netprobe", "0009_netprobebatchexecution_control_fields"),
    ]

    operations = [
        migrations.AlterField(
            model_name="netprobeexecutionregion",
            name="resolved_target",
            field=models.CharField(blank=True, default="", max_length=1024, verbose_name="解析后的目标"),
        ),
        migrations.AlterField(
            model_name="netprobebatchresult",
            name="resolved_target",
            field=models.CharField(blank=True, default="", max_length=1024, verbose_name="解析后的目标"),
        ),
        migrations.AlterField(
            model_name="probejobstep",
            name="resolved_target",
            field=models.CharField(blank=True, default="", max_length=1024, verbose_name="解析后的目标"),
        ),
    ]
