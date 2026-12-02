<?php

use F16inkin\ORB\Auth\Config\Configurator;

return [
    //Configurator::class => DI\create()->constructor('/../configs', 'auth', true)
    Configurator::class => DI\create()->constructor('configs', $hard = true)
];