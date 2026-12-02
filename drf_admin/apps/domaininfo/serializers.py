from rest_framework import serializers
from django_celery_beat.models import PeriodicTask

class PeriodicTaskSerializer(serializers.ModelSerializer):
    # 将参数转换为Python原生格式
    args = serializers.SerializerMethodField()
    
    class Meta:
        model = PeriodicTask
        fields = ['name', 'args', 'date_changed','crontab_id']  # 注意确认字段名称是否正确
        read_only_fields = fields

    def get_args(self, obj):
        """解析celery任务的args参数"""
        try:
            return eval(obj.args) if obj.args else []
        except:
            return str(obj.args)