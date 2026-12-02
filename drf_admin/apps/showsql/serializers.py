from rest_framework import serializers
from .models import DigData, PingData, WhoisData

class DigDataSerializer(serializers.ModelSerializer):
    class Meta:
        model = DigData
        fields = '__all__'

class PingDataSerializer(serializers.ModelSerializer):
    class Meta:
        model = PingData
        fields = '__all__'

class WhoisDataSerializer(serializers.ModelSerializer):
    class Meta:
        model = WhoisData
        fields = '__all__'
