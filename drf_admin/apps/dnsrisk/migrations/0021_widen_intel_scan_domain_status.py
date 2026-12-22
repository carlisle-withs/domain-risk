# Generated manually: widen IntelScanTaskDomain.status to hold insufficient_* states.

from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('dnsrisk', '0020_dnstrustregistrationbaseline'),
    ]

    operations = [
        migrations.AlterField(
            model_name='intelscantaskdomain',
            name='status',
            field=models.CharField(
                choices=[
                    ('pending', '待检测'),
                    ('normal', '正常'),
                    ('suspicious', '异常'),
                    ('insufficient_baseline', '基线不足'),
                    ('insufficient_evidence', '证据不足'),
                    ('error', '错误'),
                ],
                default='pending',
                max_length=32,
                verbose_name='状态',
            ),
        ),
    ]
