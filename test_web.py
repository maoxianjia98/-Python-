import unittest
from flask import Flask
from flask_testing import TestCase
from app import app
from app.models.db import db
from app.models.models import User
from werkzeug.security import generate_password_hash

class TestWebModule(TestCase):
    def create_app(self):
        app.config['TESTING'] = True
        app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///:memory:'
        return app
    
    def setUp(self):
        db.create_all()
        # 创建测试用户
        test_user = User(
            username='testuser',
            email='test@example.com',
            password=generate_password_hash('testpassword')
        )
        db.session.add(test_user)
        db.session.commit()
    
    def tearDown(self):
        db.session.remove()
        db.drop_all()
    
    def test_login_page(self):
        # 测试登录页面
        response = self.client.get('/login')
        self.assertEqual(response.status_code, 200)
    
    def test_register_page(self):
        # 测试注册页面
        response = self.client.get('/register')
        self.assertEqual(response.status_code, 200)
    
    def test_login(self):
        # 测试登录功能
        response = self.client.post('/login', data={
            'username': 'testuser',
            'password': 'testpassword'
        }, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Dashboard', response.data)
    
    def test_logout(self):
        # 测试登出功能
        # 先登录
        self.client.post('/login', data={
            'username': 'testuser',
            'password': 'testpassword'
        })
        # 再登出
        response = self.client.get('/logout', follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Login', response.data)

if __name__ == '__main__':
    unittest.main()
